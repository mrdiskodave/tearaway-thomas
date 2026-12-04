package com.nney.tt.osd;

import java.util.ArrayList;
import java.util.List;
import java.util.Stack;

import com.nney.tt.gfx.Colours;
import com.nney.tt.gfx.Disposable;
import com.nney.tt.gfx.Font;
import com.nney.tt.gfx.GraphicsContext;
import com.nney.tt.gfx.MultiDisposable;
import com.nney.utils.Math2;

public class StatusScreen implements Disposable, TextDest {
	private static final int[] PAL = { 0xffffffff, // 0: white
			0xffff0000, // 1: red
			0xff00ff00, // 2: green
			0xff0000ff, // 3: blue
			0xffffff00, // 4: yellow
			0xff00ffff // 5: cyan
	};

	private final Stack<PreText> unrendered = new Stack<>();

	private final MultiDisposable md = new MultiDisposable();

	private final Font font;

	private final GraphicsContext gc;

	private int currentCol = Colours.WHITE;

	private int currentKern;

	private Component message;

	private MessageWriter topMw;

	private GridComponent activeGrid;

	private int gridPosX;

	private int gridPosY;

	private MessageWriter mw;

	// ---------------------------------------------------------------------------
	// FIXED PLACES ([y], [x], [lh], [ctr]): as print_char in s195

	/** The original's screen. A fixed-place page goes on it, in the middle of ours. */
	private static final int ORIGINAL_WIDTH = 288;
	private static final int ORIGINAL_HEIGHT = 256;

	/** FRcr in s195: each new line is 13 pixels down. */
	private static final int ORIGINAL_LINE_HEIGHT = 13;

	/** A piece of text at a fixed place. */
	private static final class Placed {
		final PreText text;
		final int kern;
		final int y;
		/** In pixels, or -1 to carry on from the end of the piece before. */
		final int x;
		final boolean centred;

		Placed(PreText text, int kern, int y, int x, boolean centred) {
			this.text = text;
			this.kern = kern;
			this.y = y;
			this.x = x;
			this.centred = centred;
		}
	}

	/** The fixed-place text, or <code>null</code> for a block in the middle. */
	private List<Placed> placed;
	private int placedY;
	private int placedX = -1;
	private boolean placedCentre;
	private int lineHeight = ORIGINAL_LINE_HEIGHT;

	@Override
	public void setY(int y) {
		if (placed == null) placed = new ArrayList<>();
		placedY = y;
	}

	@Override
	public void setX(int x) {
		mustBePlaced();
		placedX = x * 2;
	}

	@Override
	public void setLineHeight(int h) {
		mustBePlaced();
		lineHeight = h;
	}

	@Override
	public void centre() {
		mustBePlaced();
		placedCentre = true;
	}

	private void mustBePlaced() {
		if (placed == null) throw new IllegalStateException("Fixed places start with [y]");
	}

	private void mustNotBePlaced() {
		if (placed != null) throw new IllegalStateException("Not on a page of fixed places");
	}

	private void addPlacedText(String text) {
		if (text.length() == 0) return;
		PreText p = new PreText(font, currentCol, currentKern, text);
		unrendered.add(p);
		placed.add(new Placed(p, currentKern, placedY, placedX, placedCentre));
		placedX = -1;
		placedCentre = false;
	}

	/**
	 * Each piece where it was put, or after the one before (print_char moves on
	 * by a character's width and the kern after every character, the last
	 * one included). Centred pieces are centred as FRcentre does it.
	 */
	private void drawPlaced() {
		int ox = (gc.screenWidth() - ORIGINAL_WIDTH) / 2;
		int oy = (gc.screenHeight() - ORIGINAL_HEIGHT) / 2;
		int cursor = 0;
		for (Placed p : placed) {
			int w = p.text.width();
			int x = p.centred ? ORIGINAL_WIDTH / 2 - w / 2 : p.x >= 0 ? p.x : cursor;
			p.text.draw(ox + x, oy + p.y);
			cursor = x + w + p.kern;
		}
	}

	// ---------------------------------------------------------------------------

	class MessageWriter {
		private final ColComponent message;

		private RowComponent row;

		MessageWriter(int j) {
			message = new ColComponent(j);
			addRow();
		}

		private void addRow() {
			row = new RowComponent(Justify.SOUTH);
			message.add(row);
		}

		public void addTable(int w, int h) {
			GridComponent grid = new GridComponent(w, h);
			grid.setVerticalPadding(vScale(10));
			row.add(grid);
			gridOn(grid);
		}

		public void addText(String text) {
			if (text.length() != 0) {
				PreText p = new PreText(font, currentCol, currentKern, text);
				unrendered.add(p);
				row.add(p);
			}
		}

		public void addCr() {
			addAdv(25);
		}

		public void addParagraph() {
			addAdv(80);
		}

		public void addAdv(int size) {
			size = vScale(size);
			addRow();
			row.add(new SpacerComponent(0, size));
			addRow();
		}

		public Component getMessage() {
			return message;
		}
	}

	public StatusScreen(GraphicsContext gc, Font font) {
		this.gc = gc;
		this.font = font;
		topMw = mw = new MessageWriter(Justify.CENTRED);
	}

	@Override
	public void setCol(int v) {
		currentCol = PAL[v];
	}

	private int vScale(int size) {
		return Math2.fracMult(font.charHeight(), size, 50);
	}

	@Override
	public void setHorizontalPadding(int hp) {
		activeGrid.setHorizontalPadding(vScale(hp));
	}

	@Override
	public void setKern(int v) {
		currentKern = v;
	}

	public void done() {
		message = mw.getMessage();
	}

	boolean isReadyToDraw() {
		return unrendered.isEmpty();
	}

	private void getReadyToDraw() {
		if (isReadyToDraw()) return;
		PreText p = unrendered.pop();
		p.render();
		md.add(p);
	}

	void draw() {
		if (placed != null) {
			drawPlaced();
			return;
		}
		int w = message.width();
		int h = message.height();
		int x = (gc.screenWidth() - w) / 2;
		int y = (gc.screenHeight() - h) / 2;
		message.draw(x, y);
	}

	/** Render all the text now rather than a piece per frame. */
	public void prepare() {
		while (!isReadyToDraw()) {
			getReadyToDraw();
		}
	}

	public void update() {
		getReadyToDraw();
		if (!isReadyToDraw()) return;
		draw();
	}

	@Override
	public void close() {
		md.close();
	}

	void gridOn(GridComponent grid) {
		activeGrid = grid;
		gridPosX = 0;
		gridPosY = 0;
		mw = new MessageWriter(Justify.WEST);
	}

	@Override
	public void endCell() {
		activeGrid.setContent(gridPosX, gridPosY, mw.getMessage());
		mw = new MessageWriter(Justify.WEST);
		gridPosX++;
		if (gridPosX == activeGrid.widthInCells()) {
			gridPosX = 0;
			gridPosY++;
			if (gridPosY == activeGrid.heightInCells()) {
				activeGrid = null;
				mw = topMw;
			}
		}
	}

	@Override
	public void addTable(int w, int h) {
		mustNotBePlaced();
		getMw().addTable(w, h);
	}

	@Override
	public void addText(String text) {
		if (placed != null) addPlacedText(text);
		else getMw().addText(text);
	}

	@Override
	public void addCr() {
		if (placed != null) placedY += lineHeight;
		else getMw().addCr();
	}

	@Override
	public void addParagraph() {
		mustNotBePlaced();
		getMw().addParagraph();
	}

	@Override
	public void addAdv(int size) {
		mustNotBePlaced();
		getMw().addAdv(size);
	}

	private MessageWriter getMw() {
		return mw;
	}
}
