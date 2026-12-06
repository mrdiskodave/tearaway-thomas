package com.nney.tt.map;

public class TextMapRle {
	/**
	 * Pack part of a map as text, for {@link #unpack(short[], int, int, String)}.
	 * The blocks are written in hex and separated by commas. A run of the same
	 * block is written as a count and the block (<code>a*1f</code> for ten of
	 * them) when that is shorter than writing each one. Every block in the
	 * range is written: to leave off trailing zeros, pass a shorter length.
	 *
	 * @param map
	 *            The map to pack.
	 * @param offset
	 *            Where in the map to start.
	 * @param length
	 *            How many blocks to pack.
	 * @return The packed text.
	 */
	public static String pack(short[] map, int offset, int length) {
		StringBuilder sb = new StringBuilder();
		int end = offset + length;
		while (offset < end) {
			int r = BinaryMapRle.countRun(map, offset, end);
			short b = map[offset];
			offset += r;
			String o1 = String.format("%x,", b);
			String o2 = String.format("%x*%x,", r, b);
			if (o1.length() * r <= o2.length()) {
				for (int x = 0; x < r; x++) {
					sb.append(o1);
				}
			}
			else {
				sb.append(o2);
			}
		}
		// drop any trailing comma
		if (sb.length() != 0) sb.deleteCharAt(sb.length() - 1);
		return sb.toString();
	}

	public static String pack(short[] map) {
		return pack(map, 0, map.length);
	}

	/**
	 * Fill part of a map from text made by {@link #pack(short[], int, int)}.
	 * The text is comma-separated hex blocks, each either a single block
	 * (<code>1f</code>) or a count and a block (<code>a*1f</code> for ten of
	 * them). Blocks beyond the end of the text are left as they are.
	 *
	 * @param map
	 *            The map to fill.
	 * @param offset
	 *            Where in the map to start.
	 * @param length
	 *            The most blocks the text may fill.
	 * @param content
	 *            The packed text.
	 * @throws RuntimeException
	 *             If the text has a character other than hex digits, ","
	 *             and "*", or holds more than <code>length</code> blocks.
	 */
	public static void unpack(short[] map, int offset, int length, String content) {
		int limit = offset + length;
		int p = 0;
		while (p < content.length()) {
			int r = 1;
			int v = 0;
			while (p < content.length()) {
				int c = content.charAt(p++);
				int z = "0123456789abcdef,*".indexOf(c);
				if (z < 0)
					throw new RuntimeException("Bad character in text packed map");
				else if (z == 16)
					break;
				else if (z == 17) {
					r = v;
					v = 0;
				}
				else {
					v <<= 4;
					v += z;
				}
			}
			if (offset + r > limit) throw new RuntimeException("Text packed map too big");
			for (int x = 0; x < r; x++) {
				map[offset++] = (short) v;
			}
		}
	}
}
