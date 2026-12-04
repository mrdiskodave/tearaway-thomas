package com.nney.tt.osd;

public interface TextDest {
	void addText(String text);

	void setCol(int v);

	void setKern(int v);

	void addCr();

	void addParagraph();

	void addAdv(int size);

	void addTable(int w, int h);

	void endCell();

	void setHorizontalPadding(int hp);

	/**
	 * gotoy in s195: from here on the text goes at fixed places on the
	 * original's screen instead of being centred as a block. Go to this line.
	 */
	void setY(int y);

	/** gotox in s195: go to this column, in the original's units of 2 pixels. */
	void setX(int x);

	/** How far each new line moves down, in pixels (FRcr in s195 is 13). */
	void setLineHeight(int h);

	/** FRcentre in s195: centre the next piece of text across the screen. */
	void centre();
}