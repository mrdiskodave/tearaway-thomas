package com.nney.tt.mapper;

/**
 * An action that may need to be done (and then undone or redone repeatedly).
 */
public interface UndoRedo {
	/**
	 * Do the action.
	 */
	void redo();

	/**
	 * Undo the action.
	 */
	void undo();

	/**
	 * An action made of two pieces of code.
	 */
	static UndoRedo of(Runnable redo, Runnable undo) {
		return new UndoRedo() {
			@Override
			public void redo() {
				redo.run();
			}

			@Override
			public void undo() {
				undo.run();
			}
		};
	}
}
