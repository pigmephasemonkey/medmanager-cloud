<?php
// Checks that every migration keeps the database readable by the previous release (php tests/migrations.php).
// Release installs switch back to the previous release when a new one fails its check (src/Release.php), and the
// switch back can't undo a migration. So a migration may only add: new tables (CREATE TABLE IF NOT EXISTS),
// new columns that are NULL or have a DEFAULT (old INSERTs don't name them), and indexes. Dropping, renaming or
// changing a table or column waits until a release that no longer uses it has been out for one version; such a
// file then carries a line "-- compat: <why the previous release no longer reads this>" and this check lets it pass.
declare(strict_types=1);

$fails = 0;
$n = 0;
foreach (glob(dirname(__DIR__) . '/migrations/*.sql') ?: [] as $file) {
    $raw = (string) file_get_contents($file);
    $name = basename($file);
    if (preg_match('/^\s*--\s*compat:\s*\S/m', $raw) === 1) {
        continue;
    }
    $sql = preg_replace('/^\s*--.*$/m', '', $raw);
    foreach (array_filter(array_map('trim', explode(';', $sql))) as $stmt) {
        $n++;
        $s = preg_replace('/\s+/', ' ', $stmt);
        $ok = false;
        if (preg_match('/^CREATE TABLE IF NOT EXISTS \w+ \(/i', $s)) {
            $ok = true;
        } elseif (preg_match('/^CREATE (UNIQUE )?INDEX /i', $s)) {
            $ok = true;
        } elseif (preg_match('/^ALTER TABLE \w+ (.+)$/i', $s, $m)) {
            $ok = true;
            foreach (preg_split('/,(?![^(]*\))/', $m[1]) as $part) {
                $part = trim($part);
                if (preg_match('/^ADD (UNIQUE )?(INDEX|KEY) /i', $part)) {
                    continue;
                }
                if (preg_match('/^ADD (COLUMN )?(IF NOT EXISTS )?\w+ /i', $part)
                    && (!preg_match('/\bNOT NULL\b/i', $part) || preg_match('/\bDEFAULT\b/i', $part))) {
                    continue;
                }
                $ok = false;
            }
        }
        if (!$ok) {
            $fails++;
            echo "FAIL: $name: the previous release may not cope with: " . substr($s, 0, 120) . "\n";
        }
    }
}
echo $fails === 0 ? "OK: $n migration statements only add tables, nullable or defaulted columns and indexes\n" : "FAILED\n";
exit($fails === 0 ? 0 : 1);
