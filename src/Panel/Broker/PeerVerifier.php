<?php
declare(strict_types=1);

namespace Nexus\Panel\Broker;

/**
 * Kernel Peer Credential Verifier (SO_PASSCRED / SCM_CREDENTIALS)
 *
 * Extracts authentic kernel-supplied (pid, uid, gid) credentials from AF_UNIX
 * ancillary control messages and fails closed for any missing or non-allowlisted UID.
 */
class PeerVerifier
{
    /** @var list<int> */
    private array $allowedUids;

    /**
     * @param list<int> $allowedUids
     * @param list<string> $allowedUsernames
     */
    public function __construct(
        array $allowedUids = [],
        array $allowedUsernames = ['root', 'panel-sys', 'www-data']
    ) {
        $resolved = [];
        foreach ($allowedUids as $uid) {
            if (is_int($uid) && $uid >= 0) {
                $resolved[$uid] = $uid;
            }
        }

        if (function_exists('posix_getpwnam')) {
            foreach ($allowedUsernames as $name) {
                $name = trim($name);
                if ($name === '') {
                    continue;
                }
                $info = @posix_getpwnam($name);
                if (is_array($info) && isset($info['uid'])) {
                    $uid = (int)$info['uid'];
                    $resolved[$uid] = $uid;
                }
            }
        }

        $this->allowedUids = array_values($resolved);
    }

    /**
     * @return list<int>
     */
    public function getAllowedUids(): array
    {
        return $this->allowedUids;
    }

    /**
     * Extract kernel-supplied SCM_CREDENTIALS from socket_recvmsg() control messages.
     *
     * @param array<int, mixed> $controlMessages
     * @return array{pid: int, uid: int, gid: int}|null
     */
    public function extractCredentials(array $controlMessages): ?array
    {
        $solSocket = defined('SOL_SOCKET') ? SOL_SOCKET : 1;
        $scmCreds = defined('SCM_CREDENTIALS') ? SCM_CREDENTIALS : 2;

        foreach ($controlMessages as $cmsg) {
            if (!is_array($cmsg)) {
                continue;
            }
            if ((int)($cmsg['level'] ?? -1) === $solSocket && (int)($cmsg['type'] ?? -1) === $scmCreds) {
                $data = $cmsg['data'] ?? null;
                if (is_array($data) && isset($data['pid'], $data['uid'], $data['gid'])) {
                    return [
                        'pid' => (int)$data['pid'],
                        'uid' => (int)$data['uid'],
                        'gid' => (int)$data['gid'],
                    ];
                }
            }
        }

        return null;
    }

    /**
     * Verify extracted peer credentials against the strict UID allowlist.
     *
     * @param array{pid?: mixed, uid?: mixed, gid?: mixed}|null $peerCred
     * @return array{authorized: bool, uid: ?int, gid: ?int, pid: ?int, reason: string}
     */
    public function verify(?array $peerCred): array
    {
        if (
            $peerCred === null
            || !isset($peerCred['uid'], $peerCred['gid'], $peerCred['pid'])
            || !is_int($peerCred['uid'])
            || !is_int($peerCred['gid'])
            || !is_int($peerCred['pid'])
        ) {
            return [
                'authorized' => false,
                'uid' => null,
                'gid' => null,
                'pid' => null,
                'reason' => 'Missing kernel SCM_CREDENTIALS peer identity.',
            ];
        }

        $uid = $peerCred['uid'];
        $gid = $peerCred['gid'];
        $pid = $peerCred['pid'];

        if (!in_array($uid, $this->allowedUids, true)) {
            return [
                'authorized' => false,
                'uid' => $uid,
                'gid' => $gid,
                'pid' => $pid,
                'reason' => "Peer uid={$uid} is not allowlisted for panel-agent.",
            ];
        }

        return [
            'authorized' => true,
            'uid' => $uid,
            'gid' => $gid,
            'pid' => $pid,
            'reason' => 'Authorized peer credential.',
        ];
    }
}
