# The arena login / reservation handshake (from decompiled script)

Read out of `research/decompiled/` 2026-09-08. This is the path a client takes
to get into a running match, as far as the *shipped script* shows it. Native
C++ (`PreLogin`, the RPC transport) is not visible here and is flagged where it
matters.

## The chain

### 1. Master server reserves a slot on the arena server

`GORealmMasterLink` (the arena server's TCP link to a realm master) receives:

```
event OnNewPendingPlayer(int avatarID, string sessionKey, int guildID,
    int teamID, int groupID, string startPoint, bool isSuperUser,
    bool isSuperUserHidden, string devObservationTarget, int destTargetAvatarID,
    bool isTargetAvatarSource, int previousGameType, byte AvatarRating,
    bool bOwnedByServer, bool bNewLogin, bool bIsBot)
```

That is the whole persona the arena server needs, pushed from the master before
the client ever connects. The arena server acks with
`PlayerManager_OnNewPendingPlayerAck(avatarID)`.

Related handlers on the same class:
`PlayerManager_OnReserveSpaceRequest(teamID1, teamID2)`,
`ReserveSpaceForTeamsEBB()` (EBB = one of the game modes),
`PlayerManager_OnPendingPlayerExpired(avatarID)`.

### 2. Arena server stores it in a pending-players table

`GOGamePlayers` (a `GODBSystem`):

```
struct native PendingPlayer;              // avatarID, sessionKey, timePassed,
                                          // bOwnedByServer, ...
var protected array<PendingPlayer> pendingPlayers;
var const config float pendingPlayerTimeout;

function int UpdatePendingPlayer(int avatarID, string sessionKey)
```

`UpdatePendingPlayer` either refreshes an existing row (match on `avatarID`) or
appends a new one. `netSystem` performance counter **56** tracks
`pendingPlayers.Length` (matches `PerformanceType` in `ServerFramework.u`).

`Tick` ages every row by `dt`; past `pendingPlayerTimeout` seconds the row is
dropped and `realmMaster.PlayerManager_OnPendingPlayerExpired(avatarID)` fires
back to the master.

### 3. Client connects with a session key in the URL

```
function PlayerController GOLogin(string Portal, string Options, out string ErrorMessage)
{
    inSessionKey = ParseOption(Options, "SessionKey");
    avatarID = GamePlayers.GetPendingPlayer(inSessionKey);
    if (avatarID <= 0) { ErrorMessage = "WRONGSID"; return none; }
    NewPlayer = GODynamicPlayerController(Login(Portal, Options, ErrorMessage));
    NewPlayer.SetAvatarID(avatarID);
    ...
}
```

`GetPendingPlayer(sessionKey)` is a linear scan of `pendingPlayers` by
`sessionKey`; on a hit it returns the `avatarID` **and removes the row**
(consume-once). Miss returns 0, login rejected with `"WRONGSID"`.

`GODevLogin` is the offline variant: `avatarID = int(ParseOption(Options,
"avatar"))`, no session key. Its error text names `SelectAvatar.exe` and
`GOGame.exe` (dev tooling).

### 4. Post-login

`GOGameInfo.GOPostLogin`: `gopc.BulkDataLogin()`,
`GamePlayers.NotifyPlayerLogin(gopc, gopc.dbAvatarID)`,
`ClientSetHUD`, team-index assignment via `GamePlayers`, then
`gopc.ReceiveArenaInstanceUniqueId(GetInstanceUniqueID())`.

## Open question: is the session-key gate actually on the retail path?

`GOGameInfo.Login` decompiles as:

```
event PlayerController Login(string Portal, string Options, out string ErrorMessage)
{
    if (true)  { return super.Login(Portal, Options, ErrorMessage); }
    else if (false) { return GOLogin(...); }
    else            { return GODevLogin(...); }
}
```

In this build the `Login` event calls `super.Login` **unconditionally** (the
other two branches are compiled-out constants), and `GOLogin` / `GODevLogin`
have **no other callers anywhere in script**. So as shipped, the script-level
`"WRONGSID"` / pending-player check is *not* reached through `Login`.

Possibilities, not yet resolved:

1. The real gate is in native `PreLogin` / the C++ RPC tier (no script override
   of `PreLogin` exists), and `GOLogin` is leftover / a server-build-only path.
2. This public-test build genuinely does not gate arena login and relied on the
   master only ever handing the URL to the right client.
3. A config/`const` switches `Login` to `GOLogin` on a real server build and the
   decompiler is showing the client-build constant folding.

For Phase 3 the mechanism in steps 1 to 3 is what to rebuild regardless; whether
to *enforce* it on first connect is a decision for when there is a client to
test against. Do not bake an assumption into code (the no-guess rule).

## Connect-URL keys the client/server read (so far)

| key | read by | meaning |
|---|---|---|
| `login` | `GOACGame.InitGame` | login server address |
| `acc` | `GOACGame.InitGame` | account name |
| `pass` | `GOACGame.InitGame` | password |
| `realmurl` | `GOACGame.InitGame` | realm status update URL |
| `rsvname` | `GOACGame.InitGame` | reserved character name (char creation) |
| `SessionKey` | `GOGameInfo.GOLogin` | pending-player reservation token |
| `avatar` | `GOGameInfo.GODevLogin` | avatar ID, offline dev login |

Cross-check against `docs/INVENTORY.md` "The client URL contract" (from binary
strings) as that list grows.
