package com.nney.datanode;

/**
 * Somewhere to write structured data (JSON-like: arrays, objects and simple
 * values) one item at a time, such as {@link NodeDataDestination} building
 * {@link Node}s or a JSON writer.
 * <p>
 * There are two kinds of container:
 * <ul>
 * <li>An array (a list) is solid data: every item written is an element, in
 * order, with no keys.</li>
 * <li>An object alternates key, value, key, value: the value is whatever
 * is written after its key.</li>
 * </ul>
 * Either can hold the other, to any depth. For example:
 *
 * <pre>
 * dd.beginObject();
 * dd.write("version");
 * dd.write(1);
 * dd.write("content");
 * dd.beginArray();
 * dd.write("1,2*3f");
 * dd.end();
 * dd.end();
 * </pre>
 */
public interface DataDestination {
	/**
	 * Start an array. Items written until the matching {@link #end()} are its
	 * elements.
	 */
	void beginArray();

	/**
	 * Start an object. Items written until the matching {@link #end()} are
	 * its keys and values, alternately.
	 */
	void beginObject();

	/**
	 * Finish the array or object most recently begun.
	 */
	void end();

	/**
	 * Write a number.
	 */
	void write(double value);

	/**
	 * Write a whole number.
	 */
	void write(int value);

	/**
	 * Write a whole number.
	 */
	void write(long value);

	/**
	 * Write <code>true</code> or <code>false</code>.
	 */
	void write(boolean value);

	/**
	 * Write a string.
	 */
	void write(String value);

	/**
	 * Write <code>null</code>.
	 */
	void writeNull();
}
