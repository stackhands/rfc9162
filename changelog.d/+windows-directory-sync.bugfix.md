Write to `PosixStore` and `PackStore` on Windows: both opened a directory to make a new name in it durable, in a way that Windows refuses, so every write failed.
