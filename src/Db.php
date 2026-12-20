<?php
declare(strict_types=1);

namespace MmCloud;

/**
 * PDO that puts a prefix in front of the server's table names (config 'table_prefix'), so the tables can share a
 * database with other software, e.g. WordPress's own database ("wp_mmcc_devices"). connect() uses it only when a
 * prefix is set; without one the server talks to plain PDO, exactly as before.
 *
 * The SQL in App.php, Move.php and migrations/ names a table only after FROM, INTO, UPDATE, JOIN, TABLE or EXISTS,
 * or as "table.column"; those are the places rewritten. tests/run.php and the API suite run with a prefix too
 * (MMCC_TEST_PREFIX), which checks that every statement is covered.
 */
final class PrefixedPdo extends \PDO
{
    public const TABLES = ['backups', 'challenges', 'deliveries', 'devices', 'moved_devices', 'moves', 'packets',
        'pairings', 'rate_limits', 'retired_devices', 'schema_migrations', 'sync_groups', 'tokens'];
    /** Letters, digits and _, at most 20 characters, so prefixed names stay under MySQL's 64. */
    public const PREFIX_RE = '/^[A-Za-z0-9_]{1,20}$/D';

    private string $prefix;
    private string $re;

    public function __construct(string $dsn, ?string $user, ?string $pass, array $options, string $prefix)
    {
        if (preg_match(self::PREFIX_RE, $prefix) !== 1) {
            throw new \InvalidArgumentException('table_prefix: letters, digits and _ only, at most 20');
        }
        parent::__construct($dsn, $user, $pass, $options);
        $this->prefix = $prefix;
        $t = implode('|', self::TABLES);
        $this->re = '/\b(?:(FROM|INTO|UPDATE|JOIN|TABLE|EXISTS)(\s+)(' . $t . ')\b|(?<![\w.`])(' . $t . ')(?=\.\w))/';
    }

    public function sql(string $sql): string
    {
        return (string) preg_replace_callback($this->re, fn(array $m) => ($m[4] ?? '') !== ''
            ? $this->prefix . $m[4]
            : $m[1] . $m[2] . $this->prefix . $m[3], $sql);
    }

    public function prepare(string $query, array $options = []): \PDOStatement|false
    {
        return parent::prepare($this->sql($query), $options);
    }

    public function query(string $query, ?int $fetchMode = null, mixed ...$fetchModeArgs): \PDOStatement|false
    {
        return $fetchMode === null ? parent::query($this->sql($query)) : parent::query($this->sql($query), $fetchMode, ...$fetchModeArgs);
    }

    public function exec(string $statement): int|false
    {
        return parent::exec($this->sql($statement));
    }
}
