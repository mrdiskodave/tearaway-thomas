package com.nney.tt.mapper;

import com.nney.tt.geom.Box;
import com.nney.tt.geom.Coord;
import com.nney.tt.map.GameMap;

public class SavedMapBlock {
	private final short[][] z;
	public final int w;
	public final int h;

	private SavedMapBlock(int w, int h) {
		this.w = w;
		this.h = h;
		this.z = new short[h][w];
	}

	public static SavedMapBlock fromMap(Box rectangle, GameMap gameMap) {
		SavedMapBlock answer = new SavedMapBlock(rectangle.width(), rectangle.height());
		answer.read(rectangle.topLeft(), gameMap);
		return answer;
	}

	public static SavedMapBlock fromSolid(int w, int h, int b) {
		SavedMapBlock answer = new SavedMapBlock(w, h);
		if (b != 0) answer.fill(b);
		return answer;
	}

	private int get(int x, int y) {
		return z[y][x];
	}

	private void set(int x, int y, int s) {
		z[y][x] = (short) s;
	}

	private void read(Coord mapPos, GameMap gameMap) {
		for (int y = 0; y < h; y++) {
			for (int x = 0; x < w; x++) {
				Coord m = mapPos.copyAndAdd(x, y);
				set(x, y, gameMap.getBlock(m));
			}
		}
	}

	public void write(Coord mapPos, GameMap gameMap) {
		for (int y = 0; y < h; y++) {
			for (int x = 0; x < w; x++) {
				Coord m = mapPos.copyAndAdd(x, y);
				gameMap.setBlock(m, get(x, y));
			}
		}
	}

	public void eorUs(Coord mapPos, GameMap gameMap) {
		for (int y = 0; y < h; y++) {
			for (int x = 0; x < w; x++) {
				Coord m = mapPos.copyAndAdd(x, y);
				set(x, y, gameMap.getBlock(m) ^ get(x, y));
			}
		}
	}

	public void eorMap(Coord mapPos, GameMap gameMap) {
		for (int y = 0; y < h; y++) {
			for (int x = 0; x < w; x++) {
				Coord m = mapPos.copyAndAdd(x, y);
				gameMap.setBlock(m, gameMap.getBlock(m) ^ get(x, y));
			}
		}
	}

	public boolean isZero() {
		for (short[] row : z) {
			for (short s : row) {
				if (s != 0) return false;
			}
		}
		return true;
	}

	public SavedMapBlock copy() {
		SavedMapBlock answer = new SavedMapBlock(w, h);
		for (int y = 0; y < h; y++) {
			for (int x = 0; x < w; x++) {
				answer.set(x, y, get(x, y));
			}
		}
		return answer;
	}

	public void fill(int currentBlock) {
		for (int y = 0; y < h; y++) {
			for (int x = 0; x < w; x++) {
				set(x, y, currentBlock);
			}
		}
	}

	public int size() {
		return w * h;
	}

	// public void dump() {
	// for (int y = 0; y < h; y++) {
	// StringBuilder sb = new StringBuilder();
	// for (int x = 0; x < w; x++) {
	// if (x!=0) sb.append(',');
	// sb.append(get(x, y));
	// }
	// System.out.println(sb);
	// }
	// }

}
