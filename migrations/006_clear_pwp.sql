-- The first move proof pwp is removed (PROTOCOL.md §11.2): it let anyone holding a server's database test password
-- guesses offline. Orders that carry it are refused, and this clears every pwp already stored. The column stays
-- (NOT NULL, '' from now on) for the previous release's INSERTs. Re-runnable: a run that stopped half way, or a
-- second run, changes nothing more.
-- compat: the previous release reads moves.pwp only for move/lookup, which then returns '' (no client checks pwp now)
UPDATE moves SET pwp = '' WHERE pwp <> ''
