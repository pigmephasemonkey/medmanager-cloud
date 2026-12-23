<?php
declare(strict_types=1);

namespace MmCloud;

use PDO;

/**
 * Moving a sync group to another server (PROTOCOL.md §11, docs/server-move-design.md) and changing a
 * device's key (§11.5). Used by App; the Workers version has the same functions in workers/src/app.ts.
 *
 * The servers never call each other: the device carries each server's signed receipt to the other.
 * Old server (role "out"): prepare-out → commit-out (needs new's prepared-in) → revert-out (needs new's abandoned-in).
 * New server (role "in"):  prepare-in → activate-in (needs old's committed-out) | abandon-in.
 */
trait Move
{
    private static int $MOVE_WINDOW_MS = 900000;          // 15 minutes: longest freeze (Jay, 2026-12-14)
    private static int $MOVE_KEEP_MS = 180 * 86400000;    // old server keeps the move record 180 days
    private static int $MOVE_ABANDON_MS = 30 * 86400000;  // new server abandons an import 30 days after expiry
    private static int $ROTATE_MAX_AGE_MS = 7 * 86400000; // a rotate request is good for 7 days
    private static int $MOVE_MAX_DEVICES = 500;

    // ---------------------------------------------------------------- server key and receipts

    /** @return array{0:\OpenSSLAsymmetricKey,1:string}|null private key and its SPKI (base64url) */
    private function moveKey(): ?array
    {
        $raw = (string) ($this->config['move_key'] ?? '');
        if ($raw === '' || $this->publicUrl() === null) {
            return null;
        }
        $der = self::unb64u($raw);
        $pem = "-----BEGIN PRIVATE KEY-----\n" . chunk_split(base64_encode($der), 64, "\n") . "-----END PRIVATE KEY-----\n";
        $k = openssl_pkey_get_private($pem);
        if ($k === false) {
            throw new HttpError(500, 'move_key_invalid');
        }
        $d = openssl_pkey_get_details($k);
        if (($d['type'] ?? null) !== OPENSSL_KEYTYPE_EC || ($d['ec']['curve_name'] ?? '') !== 'prime256v1') {
            throw new HttpError(500, 'move_key_invalid');
        }
        $spki = self::b64u(base64_decode(preg_replace('/-----[^-]+-----|\s/', '', $d['key'])));
        return [$k, $spki];
    }

    private function publicUrl(): ?string
    {
        $u = rtrim((string) ($this->config['public_url'] ?? ''), '/');
        return $u === '' ? null : $u;
    }

    private function requireMove(): array
    {
        $k = $this->moveKey();
        if ($k === null) {
            throw new HttpError(501, 'move_unsupported');
        }
        return $k;
    }

    private function serverInfo(): array
    {
        $k = $this->moveKey();
        $out = ['version' => self::VERSION, 'url' => $this->publicUrl(), 'sign_pub' => $k[1] ?? null, 'move' => $k !== null,
            'device_kind' => true, // PUT /v1/devices/self/kind and "kind"/"holds_all" in GET /v1/devices
            'dh_sig' => true,      // "dh_sig" kept and checked on join, rotate and PUT /v1/devices/self/dh-sig (§6)
            'move_pwp2' => true];  // move orders may carry pwp2 instead of (or with) pwp (§11.2)
        // Optional, informational: the server release (the VERSION file), which bin/update.php checks after a switch.
        $rel = trim((string) @file_get_contents(dirname(__DIR__) . '/VERSION'));
        if (preg_match('/^\d{1,6}\.\d{1,6}\.\d{1,6}$/D', $rel) === 1) {
            $out['release'] = $rel;
        }
        return $out;
    }

    /** Receipt: {"r": JSON string, "s": sig over "mmcc v1 move-receipt\n" + r}. */
    private function receipt(string $h, string $group, string $phase, array $extra = []): array
    {
        [$key] = $this->requireMove();
        $r = json_encode(['v' => 1, 'order' => $h, 'group' => $group, 'server' => $this->publicUrl(), 'phase' => $phase, 'at' => $this->now] + $extra,
            JSON_UNESCAPED_SLASHES);
        openssl_sign("mmcc v1 move-receipt\n" . $r, $sig, $key, OPENSSL_ALGO_SHA256);
        return ['r' => $r, 's' => self::b64u($sig)];
    }

    /** Checks a peer server's receipt against the key named in the order. @return array the receipt's fields */
    private function peerReceipt(mixed $rec, array $order, string $side, string $h, string $phase): array
    {
        if (!is_array($rec)) {
            throw new HttpError(400, 'bad_field', 'peer');
        }
        $r = $this->str($rec, 'r', '/^\{.*\}$/sD');
        $s = $this->str($rec, 's', self::B64U);
        $peer = $order[$side];
        if (!self::verify($peer['sign_pub'], "mmcc v1 move-receipt\n" . $r, $s)) {
            throw new HttpError(400, 'bad_receipt', 'receipt signature');
        }
        $f = json_decode($r, true);
        if (!is_array($f) || ($f['v'] ?? null) !== 1 || ($f['order'] ?? null) !== $h || ($f['phase'] ?? null) !== $phase
            || ($f['server'] ?? null) !== $peer['url'] || ($f['group'] ?? null) !== $order['group']) {
            throw new HttpError(400, 'bad_receipt', "expected $phase");
        }
        return $f;
    }

    // ---------------------------------------------------------------- orders

    /**
     * Reads the wire form {"o","s","gkp","pwp"?,"pwp2"?} (at least one of the two password proofs) and checks the
     * order's shape and signature (not the servers).
     * @return array{order:array,h:string,o:string,s:string,gkp:string,pwp:?string,pwp2:?string}
     */
    private function wireOrder(array $in): array
    {
        $o = $this->str($in, 'o', '/^\{.*\}$/sD');
        if (strlen($o) > 1000000) {
            throw new HttpError(413, 'too_large');
        }
        $s = $this->str($in, 's', self::B64U);
        $gkp = $this->str($in, 'gkp', self::B64U_PROOF);
        $pwp = ($in['pwp'] ?? null) === null ? null : $this->str($in, 'pwp', self::B64U_PROOF);
        $pwp2 = ($in['pwp2'] ?? null) === null ? null : $this->str($in, 'pwp2', self::B64U_PROOF);
        if ($pwp === null && $pwp2 === null) {
            throw new HttpError(400, 'bad_field', 'bad or missing field: pwp (or pwp2)');
        }
        $order = json_decode($o, true);
        if (!is_array($order) || ($order['v'] ?? null) !== 1 || ($order['type'] ?? null) !== 'move') {
            throw new HttpError(400, 'bad_order');
        }
        $this->str($order, 'group', self::HEX32);
        $this->int($order, 'epoch', 1);
        $kdf = $order['kdf'] ?? null;
        if (!is_array($kdf) || ($kdf['alg'] ?? '') !== 'pbkdf2-sha256') {
            throw new HttpError(400, 'bad_field', 'kdf');
        }
        $this->int($kdf, 'iter', 10000, 10000000);
        $this->str($kdf, 'salt', self::B64U);
        foreach (['from', 'to'] as $side) {
            $x = $order[$side] ?? null;
            if (!is_array($x)) {
                throw new HttpError(400, 'bad_field', $side);
            }
            $this->str($x, 'url', '#^https?://[^\s]{1,300}$#D');
            self::pem($this->str($x, 'sign_pub', self::B64U));
        }
        if (rtrim($order['from']['url'], '/') === rtrim($order['to']['url'], '/')) {
            throw new HttpError(400, 'bad_order', 'from and to are the same server');
        }
        $by = $this->str($order, 'by', self::HEX32);
        $created = $this->int($order, 'created', 1);
        $expires = $this->int($order, 'expires', 1);
        if ($expires <= $created || $expires - $created > self::$MOVE_WINDOW_MS) {
            throw new HttpError(400, 'bad_order', 'expires must be within 15 minutes of created');
        }
        $this->str($order, 'nonce', self::B64U);
        $devs = $order['devices'] ?? null;
        if (!is_array($devs) || !array_is_list($devs) || $devs === [] || count($devs) > self::$MOVE_MAX_DEVICES) {
            throw new HttpError(400, 'bad_field', 'devices');
        }
        $ids = [];
        foreach ($devs as $d) {
            if (!is_array($d)) {
                throw new HttpError(400, 'bad_field', 'devices');
            }
            $id = $this->str($d, 'id', self::HEX32);
            $this->str($d, 'sign_pub', self::B64U);
            $this->str($d, 'dh_pub', self::B64U);
            foreach (['name' => self::B64U_NAME, 'approved_by' => self::HEX32, 'approval' => self::B64U, 'replaced_by' => self::HEX32,
                         'dh_sig' => self::B64U_SIG] as $k => $pat) {
                if (($d[$k] ?? null) !== null) {
                    $this->str($d, $k, $pat);
                }
            }
            if (!in_array($d['status'] ?? null, ['approved', 'revoked', 'rotated'], true) || !is_bool($d['view_only'] ?? null)) {
                throw new HttpError(400, 'bad_field', 'devices');
            }
            $this->int($d, 'created');
            if (isset($ids[$id])) {
                throw new HttpError(400, 'bad_order', 'device listed twice');
            }
            $ids[$id] = $d;
        }
        $signer = $ids[$by] ?? null;
        if ($signer === null || $signer['status'] !== 'approved' || $signer['view_only']) {
            throw new HttpError(403, 'not_writer', 'by must be an approved writer in the order');
        }
        if (!self::verify($signer['sign_pub'], "mmcc v1 move-order\n" . $o, $s)) {
            throw new HttpError(401, 'bad_signature');
        }
        return ['order' => $order, 'h' => hash('sha256', $o), 'o' => $o, 's' => $s, 'gkp' => $gkp, 'pwp' => $pwp, 'pwp2' => $pwp2];
    }

    private static function sameKdf(array $stored, array $order): bool
    {
        return ($stored['alg'] ?? null) === $order['alg'] && (int) ($stored['iter'] ?? 0) === $order['iter']
            && ($stored['salt'] ?? null) === $order['salt'];
    }

    /**
     * The approval chain rule (§11.2): one creator (approved_by null, a writer), every other device approved by
     * a writer in the list, or by its own predecessor (a rotated row that names it) with the same view-only flag.
     */
    private static function checkChain(string $group, array $devs): void
    {
        $byId = [];
        foreach ($devs as $d) {
            if (self::deviceIdOf($d['sign_pub']) !== $d['id']) {
                throw new HttpError(400, 'bad_chain', 'device id does not match its key: ' . $d['id']);
            }
            $byId[$d['id']] = $d;
        }
        $creators = 0;
        foreach ($devs as $d) {
            if ($d['status'] === 'rotated' && !isset($byId[$d['replaced_by'] ?? ''])) {
                throw new HttpError(400, 'bad_chain', 'rotated device without its new key: ' . $d['id']);
            }
            if (($d['approved_by'] ?? null) === null) {
                $creators++;
                if ($d['view_only']) {
                    throw new HttpError(400, 'bad_chain', 'creator is view-only');
                }
                continue;
            }
            $ap = $byId[$d['approved_by']] ?? null;
            if ($ap === null || ($d['approval'] ?? null) === null) {
                throw new HttpError(400, 'bad_chain', 'approver missing for ' . $d['id']);
            }
            $predecessor = $ap['status'] === 'rotated' && ($ap['replaced_by'] ?? null) === $d['id'] && $ap['view_only'] === $d['view_only'];
            if ($ap['view_only'] && !$predecessor) {
                throw new HttpError(400, 'bad_chain', 'approver is view-only for ' . $d['id']);
            }
            $msg = "mmcc v1 approve\n" . $group . "\n" . $d['id'] . "\n" . ($d['view_only'] ? '1' : '0');
            if (!self::verify($ap['sign_pub'], $msg, $d['approval'])) {
                throw new HttpError(400, 'bad_chain', 'approval does not verify for ' . $d['id']);
            }
        }
        // A listed dh_sig (§6) is the device's own signature over its key-exchange key.
        foreach ($devs as $d) {
            if (($d['dh_sig'] ?? null) !== null && !self::dhSigOk($group, $d['id'], $d['sign_pub'], $d['dh_pub'], $d['dh_sig'])) {
                throw new HttpError(400, 'bad_chain', 'dh_sig does not verify for ' . $d['id']);
            }
        }
        if ($creators !== 1) {
            throw new HttpError(400, 'bad_chain', 'exactly one creator expected');
        }
    }

    /** A group's approved, revoked and rotated rows (devices and retired_devices), as the order lists them. */
    private function orderRows(string $gid): array
    {
        $rows = $this->q("SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, created, dh_sig FROM devices
                          WHERE group_id = ? AND status IN ('approved', 'revoked', 'rotated')
                          UNION ALL
                          SELECT id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, created, dh_sig FROM retired_devices
                          WHERE group_id = ? ORDER BY created, id", [$gid, $gid])->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as &$r) {
            $r['view_only'] = (int) $r['view_only'] === 1;
            $r['created'] = (int) $r['created'];
        }
        return $rows;
    }

    /** $a: this server's row, $b: the order's entry. An entry without "dh_sig" (an older app's order) skips that field. */
    private static function sameDevice(array $a, array $b): bool
    {
        foreach (['id', 'sign_pub', 'dh_pub', 'name', 'status', 'approved_by', 'approval', 'replaced_by'] as $k) {
            if (($a[$k] ?? null) !== ($b[$k] ?? null)) {
                return false;
            }
        }
        if (array_key_exists('dh_sig', $b) && ($a['dh_sig'] ?? null) !== $b['dh_sig']) {
            return false;
        }
        return $a['view_only'] === $b['view_only'] && (int) $a['created'] === (int) $b['created'];
    }

    private function moveRow(string $h, string $role): ?array
    {
        return $this->one('SELECT * FROM moves WHERE order_hash = ? AND role = ?', [$h, $role]);
    }

    /**
     * The freeze ends on time: a moving_out move past its expiry counts as aborted on any request that finds it.
     * @return array|null the live move row
     */
    private function liveMoveOut(string $gid): ?array
    {
        $m = $this->one("SELECT * FROM moves WHERE group_id = ? AND role = 'out' AND state = 'prepared'", [$gid]);
        if ($m === null) {
            $this->q("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'moving_out'", [$gid]);
            return null;
        }
        if ((int) $m['expires'] <= $this->now) {
            $this->q("UPDATE moves SET state = 'expired', updated = ? WHERE order_hash = ? AND role = 'out' AND state = 'prepared'", [$this->now, $m['order_hash']]);
            $this->q("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'moving_out'", [$gid]);
            return null;
        }
        return $m;
    }

    /** 409 group_moving while the group is frozen for a move (uploads, pairing, revoke, rotation, epoch, backup). */
    private function requireNotMoving(): void
    {
        if (($this->device['group_state'] ?? 'active') === 'moving_out') {
            throw new HttpError(409, 'group_moving', 'the group is moving to another server');
        }
    }

    // ---------------------------------------------------------------- old server

    private function movePrepareOut(array $in): array
    {
        $this->requireWriter();
        [, $pub] = $this->requireMove();
        $w = $this->wireOrder($in);
        $order = $w['order'];
        $gid = $this->device['group_id'];
        $prev = $this->moveRow($w['h'], 'out');
        if ($prev !== null) {
            if ($prev['state'] === 'prepared' || $prev['state'] === 'committed') {
                return ['receipt' => json_decode($prev['receipt_prepared'], true)];
            }
            throw new HttpError(409, 'move_' . $prev['state']);
        }
        if ($order['by'] !== $this->device['id']) {
            throw new HttpError(403, 'wrong_sender', 'by must be the calling device');
        }
        if ($order['group'] !== $gid) {
            throw new HttpError(409, 'wrong_group');
        }
        if ($order['from']['url'] !== $this->publicUrl() || $order['from']['sign_pub'] !== $pub) {
            throw new HttpError(409, 'wrong_server', 'the order names another server as from');
        }
        if ($this->now >= $order['expires']) {
            throw new HttpError(409, 'move_expired');
        }
        $g = $this->group($gid);
        if ($g['state'] === 'moving_out') {
            $live = $this->liveMoveOut($gid);
            if ($live !== null) {
                throw new HttpError(409, 'move_in_progress', $live['order_hash']);
            }
            $g = $this->group($gid);
        }
        if ($g['state'] !== 'active') {
            throw new HttpError(409, 'group_not_active');
        }
        if ($order['epoch'] !== (int) $g['epoch'] || !self::sameKdf(self::kdfOut($g), $order['kdf'])) {
            throw new HttpError(409, 'order_mismatch', 'epoch or kdf differs from this server');
        }
        $mine = $this->orderRows($gid);
        $theirs = [];
        foreach ($order['devices'] as $d) {
            $theirs[$d['id']] = $d;
        }
        $same = count($mine) === count($theirs);
        foreach ($mine as $r) {
            $same = $same && isset($theirs[$r['id']]) && self::sameDevice($r, $theirs[$r['id']]);
        }
        if (!$same) {
            throw new HttpError(409, 'order_mismatch', 'device list differs from this server');
        }
        $receipt = $this->receipt($w['h'], $gid, 'prepared-out');
        $this->db->beginTransaction();
        $this->q("UPDATE sync_groups SET state = 'moving_out' WHERE id = ?", [$gid]);
        $pending = $this->q("SELECT new_device_id FROM pairings WHERE group_id = ? AND status IN ('open', 'joined') AND new_device_id IS NOT NULL", [$gid])
            ->fetchAll(PDO::FETCH_COLUMN);
        $this->q("UPDATE pairings SET status = 'cancelled' WHERE group_id = ? AND status IN ('open', 'joined')", [$gid]);
        $this->q("DELETE FROM devices WHERE group_id = ? AND status = 'pending'", [$gid]);
        $this->q('INSERT INTO moves (order_hash, role, group_id, order_text, order_sig, gkp, pwp, pwp2, state, expires, receipt_prepared, created, updated)
                  VALUES (?, \'out\', ?, ?, ?, ?, ?, ?, \'prepared\', ?, ?, ?, ?)',
            [$w['h'], $gid, $w['o'], $w['s'], $w['gkp'], $w['pwp'] ?? '', $w['pwp2'], $order['expires'], json_encode($receipt, JSON_UNESCAPED_SLASHES), $this->now, $this->now]);
        $this->db->commit();
        return ['receipt' => $receipt, 'cancelled_pairings' => count($pending)];
    }

    /** Repeat of a commit that already happened: the caller's token is gone, new's prepared-in receipt proves the caller. */
    private function moveCommitRepeat(array $in): ?array
    {
        $h = $in['order'] ?? null;
        if (!is_string($h) || !preg_match(self::HEX64, $h)) {
            return null;
        }
        $m = $this->moveRow($h, 'out');
        if ($m === null || $m['state'] !== 'committed') {
            return null;
        }
        $this->peerReceipt($in['peer'] ?? null, json_decode($m['order_text'], true), 'to', $h, 'prepared-in');
        return ['receipt' => json_decode($m['receipt_final'], true)];
    }

    private function moveCommitOut(array $in): array
    {
        $this->requireWriter();
        $this->requireMove();
        $h = $this->str($in, 'order', self::HEX64);
        $m = $this->moveRow($h, 'out');
        if ($m === null || $m['group_id'] !== $this->device['group_id']) {
            throw new HttpError(404, 'no_move');
        }
        $order = json_decode($m['order_text'], true);
        $this->peerReceipt($in['peer'] ?? null, $order, 'to', $h, 'prepared-in');
        if ($m['state'] === 'committed') {
            return ['receipt' => json_decode($m['receipt_final'], true)];
        }
        if ($m['state'] !== 'prepared' || $this->liveMoveOut($m['group_id']) === null) {
            throw new HttpError(409, 'move_' . ($m['state'] === 'prepared' ? 'expired' : $m['state']));
        }
        $gid = $m['group_id'];
        $resync = $this->q("SELECT DISTINCT d.id FROM devices d JOIN deliveries x ON x.device_id = d.id AND x.acked IS NULL
                            WHERE d.group_id = ? AND d.status = 'approved' ORDER BY d.id", [$gid])->fetchAll(PDO::FETCH_COLUMN);
        $backup = null;
        $bk = $this->one('SELECT * FROM backups WHERE group_id = ?', [$gid]);
        if ($bk !== null) {
            $raw = self::unb64u($bk['blob_enc']);
            $blob = openssl_decrypt(substr($raw, 12, -16), 'aes-256-gcm', $this->serverKey(), OPENSSL_RAW_DATA, substr($raw, 0, 12), substr($raw, -16), $gid);
            if ($blob === false) {
                throw new HttpError(500, 'backup_unreadable');
            }
            $backup = ['token_hash' => $bk['token_hash'], 'blob' => $blob];
        }
        $receipt = $this->receipt($h, $gid, 'committed-out', ['resync' => $resync, 'backup' => $backup]);
        $ids = $this->q('SELECT id FROM devices WHERE group_id = ?', [$gid])->fetchAll(PDO::FETCH_COLUMN);
        $this->db->beginTransaction();
        $pids = $this->q('SELECT pid FROM packets WHERE group_id = ?', [$gid])->fetchAll(PDO::FETCH_COLUMN);
        foreach (array_chunk($pids, 500) as $chunk) {
            $inq = implode(',', array_fill(0, count($chunk), '?'));
            $this->q("DELETE FROM deliveries WHERE pid IN ($inq)", $chunk);
            $this->q("DELETE FROM packets WHERE pid IN ($inq)", $chunk);
        }
        foreach (array_chunk($ids, 500) as $chunk) {
            $inq = implode(',', array_fill(0, count($chunk), '?'));
            $this->q("DELETE FROM tokens WHERE device_id IN ($inq)", $chunk);
            $this->q("DELETE FROM challenges WHERE device_id IN ($inq)", $chunk);
            $this->q("DELETE FROM deliveries WHERE device_id IN ($inq)", $chunk);
        }
        $this->q('DELETE FROM pairings WHERE group_id = ?', [$gid]);
        $this->q('DELETE FROM backups WHERE group_id = ?', [$gid]);
        $this->q('DELETE FROM devices WHERE group_id = ?', [$gid]);
        $this->q('DELETE FROM retired_devices WHERE group_id = ?', [$gid]);
        $this->q('DELETE FROM sync_groups WHERE id = ?', [$gid]);
        $ins = $this->db->prepare('INSERT IGNORE INTO moved_devices (device_id, order_hash) VALUES (?, ?)');
        foreach ($order['devices'] as $d) {
            $ins->execute([$d['id'], $h]);
        }
        $this->q("UPDATE moves SET state = 'committed', receipt_final = ?, peer_receipt = ?, resync = ?, updated = ? WHERE order_hash = ? AND role = 'out'",
            [json_encode($receipt, JSON_UNESCAPED_SLASHES), json_encode($in['peer'], JSON_UNESCAPED_SLASHES), json_encode($resync), $this->now, $h]);
        $this->db->commit();
        return ['receipt' => $receipt];
    }

    private function moveAbortOut(array $in): array
    {
        $this->requireWriter();
        $h = $this->str($in, 'order', self::HEX64);
        $m = $this->moveRow($h, 'out');
        if ($m === null || $m['group_id'] !== $this->device['group_id']) {
            throw new HttpError(404, 'no_move');
        }
        if ($m['state'] === 'committed') {
            throw new HttpError(409, 'move_committed');
        }
        if ($m['state'] === 'prepared') {
            $this->db->beginTransaction();
            $this->q("UPDATE moves SET state = 'aborted', updated = ? WHERE order_hash = ? AND role = 'out'", [$this->now, $h]);
            $this->q("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'moving_out'", [$m['group_id']]);
            $this->db->commit();
        }
        return ['ok' => true];
    }

    /** Signed request by a writer in the stored order: take the group back after the new server abandoned it. */
    private function moveRevertOut(array $p): array
    {
        $this->requireMove();
        $h = $this->str($p, 'order', self::HEX64);
        $m = $this->moveRow($h, 'out');
        if ($m === null) {
            throw new HttpError(404, 'no_move');
        }
        $order = json_decode($m['order_text'], true);
        $me = null;
        foreach ($order['devices'] as $d) {
            if ($d['id'] === $p['device']['id']) {
                $me = $d;
            }
        }
        if ($me === null || $me['sign_pub'] !== $p['device']['sign_pub'] || $me['status'] !== 'approved' || $me['view_only']) {
            throw new HttpError(403, 'not_writer');
        }
        $this->peerReceipt($p['peer'] ?? null, $order, 'to', $h, 'abandoned-in');
        if ($m['state'] === 'reverted') {
            return ['receipt' => json_decode($m['receipt_revert'], true)];
        }
        if ($m['state'] !== 'committed') {
            throw new HttpError(409, 'move_' . $m['state']);
        }
        $gid = $order['group'];
        if ($this->one('SELECT id FROM sync_groups WHERE id = ?', [$gid]) !== null) {
            throw new HttpError(409, 'group_exists');
        }
        $approved = [];
        foreach ($order['devices'] as $d) {
            if ($d['status'] === 'approved') {
                $approved[] = $d['id'];
                if ($this->one('SELECT id FROM devices WHERE id = ?', [$d['id']]) !== null) {
                    throw new HttpError(409, 'device_exists', $d['id']);
                }
            }
        }
        $receipt = $this->receipt($h, $gid, 'reverted-out', ['resync' => $approved]);
        $this->db->beginTransaction();
        $this->q("INSERT INTO sync_groups (id, epoch, kdf, created, state) VALUES (?, ?, ?, ?, 'active')",
            [$gid, $order['epoch'], json_encode($order['kdf'], JSON_UNESCAPED_SLASHES), $this->now]);
        $this->insertOrderDevices($gid, $order['devices'], false, true);
        $this->q('DELETE FROM moved_devices WHERE order_hash = ?', [$h]);
        $this->q("UPDATE moves SET state = 'reverted', receipt_revert = ?, updated = ? WHERE order_hash = ? AND role = 'out'",
            [json_encode($receipt, JSON_UNESCAPED_SLASHES), $this->now, $h]);
        $this->db->commit();
        return ['receipt' => $receipt];
    }

    /** Signed request by a device in a committed order: the move record (§11.1). */
    private function moveLookup(array $p): array
    {
        $this->rateLimit('lookup-ip:' . $this->ip, 10, 600000);
        $gid = $this->str($p, 'group', self::HEX32);
        $rows = $this->q("SELECT * FROM moves WHERE group_id = ? AND role = 'out' AND state = 'committed' ORDER BY updated DESC", [$gid])
            ->fetchAll(PDO::FETCH_ASSOC);
        foreach ($rows as $m) {
            $order = json_decode($m['order_text'], true);
            foreach ($order['devices'] as $d) {
                if ($d['id'] === $p['device']['id'] && $d['sign_pub'] === $p['device']['sign_pub']) {
                    // pwp is '' in the row of an order that carried only pwp2 (the column predates pwp2)
                    return ['o' => $m['order_text'], 's' => $m['order_sig'], 'gkp' => $m['gkp'], 'pwp' => $m['pwp'] === '' ? null : $m['pwp'],
                        'pwp2' => $m['pwp2'], 'committed' => json_decode($m['receipt_final'], true)];
                }
            }
        }
        throw new HttpError(404, 'no_move');
    }

    /** True when this device id belongs to a group that moved away (auth/challenge answers 410). */
    private function deviceMovedAway(string $id): bool
    {
        return $this->one("SELECT 1 AS x FROM moved_devices md JOIN moves m ON m.order_hash = md.order_hash AND m.role = 'out'
                           WHERE md.device_id = ? AND m.state = 'committed'", [$id]) !== null;
    }

    // ---------------------------------------------------------------- new server

    private function movePrepareIn(array $in): array
    {
        [, $pub] = $this->requireMove();
        $this->rateLimit('move-in:' . $this->ip, 10, 3600000);
        $w = $this->wireOrder($in);
        $order = $w['order'];
        $h = $w['h'];
        $gid = $order['group'];
        $prev = $this->moveRow($h, 'in');
        if ($prev !== null) {
            if ($prev['state'] === 'prepared' || $prev['state'] === 'activated') {
                return ['receipt' => json_decode($prev['receipt_prepared'], true)];
            }
            throw new HttpError(409, 'move_' . $prev['state']);
        }
        if ($order['to']['url'] !== $this->publicUrl() || $order['to']['sign_pub'] !== $pub) {
            throw new HttpError(409, 'wrong_server', 'the order names another server as to');
        }
        if ($this->now >= $order['expires']) {
            throw new HttpError(409, 'move_expired');
        }
        self::checkChain($gid, $order['devices']);
        $leftover = false;
        $g = $this->one('SELECT * FROM sync_groups WHERE id = ?', [$gid]);
        if ($g !== null) {
            if ($g['state'] !== 'importing' || !self::sameKdf(self::kdfOut($g), $order['kdf'])) {
                throw new HttpError(409, 'group_exists');
            }
            $leftover = true;
        } else {
            $this->requireRoomForGroup(); // a move in is the second way to make a group here
        }
        $clashes = [];
        $retired = [];
        foreach ($order['devices'] as $d) {
            $row = $this->one('SELECT d.group_id, d.sign_pub, g.state, g.kdf FROM devices d LEFT JOIN sync_groups g ON g.id = d.group_id WHERE d.id = ?', [$d['id']]);
            if ($row === null) {
                continue;
            }
            $samePairing = $leftover && $row['group_id'] === $gid && $row['sign_pub'] === $d['sign_pub'];
            if ($samePairing) {
                continue;
            }
            if ($d['status'] !== 'approved') {
                $retired[$d['id']] = true;
                continue;
            }
            $clashes[] = ['id' => $d['id'], 'reason' => 'id_in_use'];
        }
        if ($clashes !== []) {
            throw new HttpError(409, 'device_exists', 'device ids already on this server', ['clashes' => $clashes]);
        }
        $receipt = $this->receipt($h, $gid, 'prepared-in');
        $this->db->beginTransaction();
        if ($leftover) {
            // An earlier attempt for this group is replaced: it can never activate now, so it gets its abandoned-in
            // receipt, which the old server needs to revert that attempt if it had already committed it.
            $replaced = $this->q("SELECT order_hash FROM moves WHERE group_id = ? AND role = 'in' AND state = 'prepared'", [$gid])
                ->fetchAll(PDO::FETCH_COLUMN);
            foreach ($replaced as $rh) {
                $this->q("UPDATE moves SET state = 'abandoned', receipt_final = ?, updated = ? WHERE order_hash = ? AND role = 'in'",
                    [json_encode($this->receipt($rh, $gid, 'abandoned-in'), JSON_UNESCAPED_SLASHES), $this->now, $rh]);
            }
            $this->dropGroupRows($gid);
        }
        $this->q("INSERT INTO sync_groups (id, epoch, kdf, created, state) VALUES (?, ?, ?, ?, 'importing')",
            [$gid, $order['epoch'], json_encode($order['kdf'], JSON_UNESCAPED_SLASHES), $this->now]);
        $this->insertOrderDevices($gid, $order['devices'], $retired, false);
        $this->q('INSERT INTO moves (order_hash, role, group_id, order_text, order_sig, gkp, pwp, pwp2, state, expires, receipt_prepared, created, updated)
                  VALUES (?, \'in\', ?, ?, ?, ?, ?, ?, \'prepared\', ?, ?, ?, ?)',
            [$h, $gid, $w['o'], $w['s'], $w['gkp'], $w['pwp'] ?? '', $w['pwp2'], $order['expires'], json_encode($receipt, JSON_UNESCAPED_SLASHES), $this->now, $this->now]);
        $this->db->commit();
        return ['receipt' => $receipt];
    }

    /**
     * Inserts an order's devices. $retired: ids (as keys) to keep in retired_devices instead (true: every
     * revoked or rotated id that is taken here). $resync: approved devices wait for a full copy.
     */
    private function insertOrderDevices(string $gid, array $devs, array|bool $retired, bool $resync): void
    {
        foreach ($devs as $d) {
            $args = [$d['id'], $gid, $d['sign_pub'], $d['dh_pub'], $d['name'] ?? null, $d['status'], $d['view_only'] ? 1 : 0,
                $d['approved_by'] ?? null, $d['approval'] ?? null, $d['replaced_by'] ?? null, $d['created'], $d['dh_sig'] ?? null];
            $toRetired = $retired === true
                ? ($d['status'] !== 'approved' && $this->one('SELECT id FROM devices WHERE id = ?', [$d['id']]) !== null)
                : isset($retired[$d['id']]);
            if ($toRetired) {
                $this->q('REPLACE INTO retired_devices (id, group_id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, created, dh_sig)
                          VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', $args);
                continue;
            }
            $needs = $resync && $d['status'] === 'approved' ? 1 : 0;
            $this->q('INSERT INTO devices (id, group_id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, replaced_by, created, dh_sig, needs_resync, resync_since)
                      VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)', array_merge($args, [$needs, $needs === 1 ? $this->now : null]));
        }
    }

    private function dropGroupRows(string $gid): void
    {
        $this->q('DELETE FROM devices WHERE group_id = ?', [$gid]);
        $this->q('DELETE FROM retired_devices WHERE group_id = ?', [$gid]);
        $this->q('DELETE FROM sync_groups WHERE id = ?', [$gid]);
    }

    private function moveActivateIn(array $in): array
    {
        $this->requireMove();
        $h = $this->str($in, 'order', self::HEX64);
        $m = $this->moveRow($h, 'in');
        if ($m === null) {
            throw new HttpError(404, 'no_move');
        }
        $order = json_decode($m['order_text'], true);
        $f = $this->peerReceipt($in['peer'] ?? null, $order, 'from', $h, 'committed-out');
        if ($m['state'] === 'activated') {
            return ['receipt' => json_decode($m['receipt_final'], true)];
        }
        if ($m['state'] !== 'prepared') {
            throw new HttpError(409, 'move_' . $m['state']);
        }
        $gid = $m['group_id'];
        $resync = array_values(array_filter(is_array($f['resync'] ?? null) ? $f['resync'] : [], fn($x) => is_string($x) && preg_match(self::HEX32, $x)));
        $backup = $f['backup'] ?? null;
        $receipt = $this->receipt($h, $gid, 'activated-in');
        $this->db->beginTransaction();
        $this->q("UPDATE sync_groups SET state = 'active' WHERE id = ? AND state = 'importing'", [$gid]);
        foreach ($resync as $id) {
            $this->q("UPDATE devices SET needs_resync = 1, resync_since = ? WHERE id = ? AND group_id = ? AND status = 'approved'", [$this->now, $id, $gid]);
        }
        if (is_array($backup) && is_string($backup['blob'] ?? null) && is_string($backup['token_hash'] ?? null)
            && preg_match(self::HEX64, $backup['token_hash']) && strlen($backup['blob']) <= 20000 && preg_match(self::B64U, $backup['blob'])) {
            $nonce = random_bytes(12);
            $ct = openssl_encrypt($backup['blob'], 'aes-256-gcm', $this->serverKey(), OPENSSL_RAW_DATA, $nonce, $tag, $gid);
            $this->q('REPLACE INTO backups (group_id, token_hash, blob_enc, updated) VALUES (?, ?, ?, ?)',
                [$gid, $backup['token_hash'], self::b64u($nonce . $ct . $tag), $this->now]);
        }
        $this->q("UPDATE moves SET state = 'activated', receipt_final = ?, peer_receipt = ?, resync = ?, updated = ? WHERE order_hash = ? AND role = 'in'",
            [json_encode($receipt, JSON_UNESCAPED_SLASHES), json_encode($in['peer'], JSON_UNESCAPED_SLASHES), json_encode($resync), $this->now, $h]);
        $this->db->commit();
        return ['receipt' => $receipt];
    }

    private function moveAbandonIn(array $in): array
    {
        $this->requireMove();
        $h = $this->str($in, 'order', self::HEX64);
        $s = $this->str($in, 's', self::B64U);
        $m = $this->moveRow($h, 'in');
        if ($m === null) {
            throw new HttpError(404, 'no_move');
        }
        $order = json_decode($m['order_text'], true);
        $ok = false;
        foreach ($order['devices'] as $d) {
            if ($d['status'] === 'approved' && !$d['view_only'] && self::verify($d['sign_pub'], "mmcc v1 move-abandon\n" . $h, $s)) {
                $ok = true;
                break;
            }
        }
        if (!$ok) {
            throw new HttpError(401, 'bad_signature');
        }
        if ($m['state'] === 'abandoned') {
            return ['receipt' => json_decode($m['receipt_final'], true)];
        }
        if ($m['state'] !== 'prepared') {
            throw new HttpError(409, 'move_' . $m['state']);
        }
        return ['receipt' => $this->abandonIn($m)];
    }

    private function abandonIn(array $m): array
    {
        $receipt = $this->receipt($m['order_hash'], $m['group_id'], 'abandoned-in');
        $this->db->beginTransaction();
        $g = $this->one('SELECT state FROM sync_groups WHERE id = ?', [$m['group_id']]);
        if ($g !== null && $g['state'] === 'importing') {
            $this->dropGroupRows($m['group_id']);
        }
        $this->q("UPDATE moves SET state = 'abandoned', receipt_final = ?, updated = ? WHERE order_hash = ? AND role = 'in'",
            [json_encode($receipt, JSON_UNESCAPED_SLASHES), $this->now, $m['order_hash']]);
        $this->db->commit();
        return $receipt;
    }

    // ---------------------------------------------------------------- key rotation (§11.5)

    private function rotateRequest(string $id, array $in): array
    {
        $this->requireWriter();
        $this->requireNotMoving();
        $created = $this->int($in, 'created', 1);
        $s = $this->str($in, 's', self::B64U);
        if ($created > $this->now + 300000 || $this->now - $created > self::$ROTATE_MAX_AGE_MS) {
            throw new HttpError(400, 'stale_request');
        }
        $gid = $this->device['group_id'];
        $t = $this->one("SELECT id FROM devices WHERE id = ? AND group_id = ? AND status = 'approved'", [$id, $gid]);
        if ($t === null) {
            throw new HttpError(404, 'no_device');
        }
        if (!self::verify($this->device['sign_pub'], "mmcc v1 rotate-request\n" . $gid . "\n" . $id . "\n" . $created, $s)) {
            throw new HttpError(400, 'bad_signature');
        }
        $req = ['by' => $this->device['id'], 'created' => $created, 's' => $s];
        $this->q('UPDATE devices SET rotate_request = ? WHERE id = ?', [json_encode($req), $id]);
        return ['ok' => true];
    }

    private function rotate(array $in): array
    {
        $this->requireNotMoving();
        if (($this->device['group_state'] ?? 'active') !== 'active') {
            throw new HttpError(409, 'group_not_active');
        }
        $old = $this->device;
        $gid = $old['group_id'];
        $pub = $this->str($in, 'sign_pub', self::B64U);
        $dh = $this->str($in, 'dh_pub', self::B64U);
        self::pem($pub);
        self::pem($dh);
        $name = ($in['name'] ?? null) !== null ? $this->str($in, 'name', self::B64U_NAME) : null;
        $approval = $this->str($in, 'approval', self::B64U);
        $proof = $this->str($in, 'proof', self::B64U);
        $dhSig = $this->optDhSig($in); // by the new key over the new id (§6)
        $new = self::deviceIdOf($pub);
        $vo = (int) $old['view_only'] === 1 ? '1' : '0';
        if (!self::verify($old['sign_pub'], "mmcc v1 approve\n" . $gid . "\n" . $new . "\n" . $vo, $approval)) {
            throw new HttpError(400, 'bad_approval');
        }
        if (!self::verify($pub, "mmcc v1 rotate\n" . $gid . "\n" . $old['id'] . "\n" . $new, $proof)) {
            throw new HttpError(400, 'bad_signature', 'proof');
        }
        self::requireDhSig($dhSig, $gid, $new, $pub, $dh);
        if ($this->one('SELECT id FROM devices WHERE id = ?', [$new]) !== null
            || $this->one('SELECT id FROM retired_devices WHERE id = ?', [$new]) !== null) {
            throw new HttpError(409, 'device_exists');
        }
        $this->db->beginTransaction();
        $this->q("INSERT INTO devices (id, group_id, sign_pub, dh_pub, name, status, view_only, approved_by, approval, needs_resync, resync_since, created, dh_sig)
                  VALUES (?, ?, ?, ?, ?, 'approved', ?, ?, ?, ?, ?, ?, ?)",
            [$new, $gid, $pub, $dh, $name, (int) $old['view_only'], $old['id'], $approval, (int) $old['needs_resync'], $old['resync_since'], $this->now, $dhSig]);
        $this->q("UPDATE devices SET status = 'rotated', replaced_by = ?, rotate_request = NULL WHERE id = ?", [$new, $old['id']]);
        $this->q('UPDATE deliveries SET device_id = ? WHERE device_id = ? AND acked IS NULL', [$new, $old['id']]);
        $this->q('DELETE FROM deliveries WHERE device_id = ?', [$old['id']]);
        $this->q('DELETE FROM tokens WHERE device_id = ?', [$old['id']]);
        $this->q('DELETE FROM challenges WHERE device_id = ?', [$old['id']]);
        $this->cancelPairingsOf($old['id']);
        $this->db->commit();
        return ['ok' => true, 'device' => $new];
    }

    // ---------------------------------------------------------------- maintenance

    private function moveCleanup(): array
    {
        $expired = $this->q("SELECT group_id FROM moves WHERE role = 'out' AND state = 'prepared' AND expires <= ?", [$this->now])
            ->fetchAll(PDO::FETCH_COLUMN);
        foreach ($expired as $gid) {
            $this->liveMoveOut($gid);
        }
        $stale = $this->q("SELECT * FROM moves WHERE role = 'in' AND state = 'prepared' AND expires < ?", [$this->now - self::$MOVE_ABANDON_MS])
            ->fetchAll(PDO::FETCH_ASSOC);
        $abandoned = 0;
        if ($stale !== [] && $this->moveKey() !== null) { // without a move key no receipt can be signed: leave them
            foreach ($stale as $m) {
                $this->abandonIn($m);
                $abandoned++;
            }
        }
        $old = $this->q('SELECT order_hash FROM moves WHERE state <> \'prepared\' AND updated < ?', [$this->now - self::$MOVE_KEEP_MS])
            ->fetchAll(PDO::FETCH_COLUMN);
        foreach ($old as $h) {
            $this->q('DELETE FROM moved_devices WHERE order_hash = ?', [$h]);
            $this->q("DELETE FROM moves WHERE order_hash = ? AND state <> 'prepared'", [$h]);
        }
        return ['moves_expired' => count($expired), 'moves_abandoned' => $abandoned, 'moves_deleted' => count($old)];
    }
}
