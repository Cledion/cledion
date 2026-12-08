# The planted repository

A synthetic app for `cledion-scan`'s golden tests: every library of the scan's table, aliases, a
wrapper called from three places, models from a setting and from a constant, JSON and label
answers, tools in a loop, literal system prompts, a test folder and a file of a language the scan
does not read. The tests copy it to a temporary folder and add what is not committed: a `.env`
file, a link pointing outside the folder, a file over 2 MiB, and (in the key test) a fake key
built at run time.

Nothing here runs: the scan only reads it. No name in it is a real company's.
