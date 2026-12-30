# Windows flush test

Which flush makes a rename on NTFS survive a power cut, when a different process does the flushing?

1. One process saves a file, and renames it over an old one.
2. Another process flushes something, such as the folder.
3. The raw disk is copied, without anything that Windows only has in memory.
4. The copy is mounted, so that Windows recovers it, and the test looks at which file is there.

It does this with files of 100 and 4096 bytes, because NTFS keeps small files inside its own file table.

It also checks that a user without administrator rights can flush the root folder of `C:\`.

The results are on the summary page of each workflow run. They come from a virtual disk, so they don't show whether a physical drive obeys a flush.
