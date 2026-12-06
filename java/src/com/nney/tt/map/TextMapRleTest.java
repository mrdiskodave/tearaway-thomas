package com.nney.tt.map;

import java.util.Arrays;
import junit.framework.TestCase;

public class TextMapRleTest extends TestCase {
	public void assetOutputMatchesAndRoundTrips(short[] input, String expectOutput) {
		String packed = TextMapRle.pack(input);
		// Did it pack as we expected?
		if (expectOutput!=null) {
			assertEquals(expectOutput, packed);	
		} 
		short[] unpacked = new short[input.length];
		TextMapRle.unpack(unpacked, 0, input.length, packed);
		// Did it unpack back to what we started with?
		assertTrue(Arrays.equals(unpacked, input));
	}

	public void assertRoundTrips(short[] input) {
		assetOutputMatchesAndRoundTrips(input, null);
	}

	public void assertSolidRoundTrips(int value, int repeat) {
		short[] input = new short[repeat];
		Arrays.fill(input, (short) value);
		assertRoundTrips(input);
	}

	public void test() throws Exception {
		// JUST worth it (3f,3f is a char longer)
		assetOutputMatchesAndRoundTrips(new short[] { 63, 63 }, "2*3f");

		// a draw (2x1 is the same length)
		assetOutputMatchesAndRoundTrips(new short[] { 1, 1 }, "1,1");

		// a general test
		assetOutputMatchesAndRoundTrips(new short[] { 1, 1, 2, 1, 1, 1, 1, 1, 63 }, "1,1,2,5*1,3f");

		// zeros are packed like any other block, trailing ones too
		assetOutputMatchesAndRoundTrips(new short[] { 0, 0, 1, 1, 2, 1, 1, 1, 1, 1, 63, 0 }, "0,0,1,1,2,5*1,3f,0");
		assetOutputMatchesAndRoundTrips(new short[] { 0 }, "0");
		assetOutputMatchesAndRoundTrips(new short[] { 0, 0 }, "0,0");
		assetOutputMatchesAndRoundTrips(new short[] { 0, 0, 0 }, "3*0");

		// test of nothing
		assetOutputMatchesAndRoundTrips(new short[] { }, "");

		// test of large solids
		assertSolidRoundTrips(255, 0xfff);
		assertSolidRoundTrips(1, 0xffff);
		assertSolidRoundTrips(2, 0xfffff);
		assertSolidRoundTrips(0, 0xfffff);
	}
}
