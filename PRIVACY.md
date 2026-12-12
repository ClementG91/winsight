# Privacy Policy

**Last updated: 2026-12-12**

WinSight is a security tool. A security tool that quietly reports on the machine it is supposed to be
protecting is a contradiction, so this policy is short by design: there is very little to describe.

## What stays local by default

WinSight has no telemetry, analytics, crash-reporting service, automatic update check, account or
maintainer-operated server. Installing and running it with its default settings sends no scan result
anywhere. The optional VirusTotal lookup described below is the sole exception and requires a key
supplied by the user.

Everything WinSight produces stays on your machine:

| Data | Where it lives | Why |
|---|---|---|
| Scan findings | In memory, and in a file only when **you** export one | The report you asked for |
| Reference of this computer | `%LocalAppData%\WinSight\reference.json`, only once **you** save one. It holds the full result of twelve checks, including command lines and paths | So `winsight changes` can compare with it |
| Alert journal | `%LocalAppData%\WinSight\alerts.log`, capped at 500 entries and 16 MiB before an oversized file is preserved aside. A camera/microphone entry holds the app, its name and the processes found | So a detection survives a notification Windows suppressed |
| Known network applications | `%LocalAppData%\WinSight\known-network-apps.json`, only once **you** turn the alert on. It holds the applications that used the network, by path or signer, and when the history was last read | So an application is announced once |
| Crash reports | `%LocalAppData%\WinSight\crashes`, at most 20 reports of 256 KiB | So a crash can be diagnosed by its owner |
| Firewall policy | The service's own state, on this machine | So your rules survive a reboot |
| Protection choices | `%LocalAppData%\WinSight\protection.txt` (ransomware, network alert) and `canary-manifest.txt` | So the choice survives a restart, and decoys left by a crash can be removed |
| Decoy naming seed | `%LocalAppData%\WinSight\canary-seed.bin`, 32 random bytes, never transmitted | So decoy names cannot be recognised from this repository's source |
| UI language | `%LocalAppData%\WinSight\ui-language.txt` | So the app opens in your language |

You can delete any of it at any time. Uninstalling removes the application; the folders above are
yours to keep or delete.

### What ransomware protection reads while it is on

This is not a scan result and leaves no record, but it is file access on your personal documents and
you should know it happens. While the protection is enabled, WinSight watches Documents, Desktop,
Pictures, Downloads, Videos and Music, including their subfolders. For each file created or modified
there it reads **the first 4 KiB** to score how random the content looks - which is how encryption in
progress is distinguished from ordinary saving. Formats that are compressed by design (Office and
OpenDocument files, ZIP, 7-Zip, RAR and other archives, photos, audio, video, PDF, executables and
packages) are opened and read the same way, up to 4 KiB, but only to check that the file starts as its
format says: a file whose header matches is left alone without being scored, and only one whose header
does not match is scored. A few formats are skipped without being opened at all (`.iso`, `.mpg`,
`.mpeg`, `.br`, `.bak`), as are files inside a `.git` folder.

Nothing read this way is stored, logged, or transmitted. The score is a number, it is used
immediately, and it is discarded. What the protection concludes is kept: an alert names the folder and
the files that triggered it, and a response you approve is written to the local response journal,
the rule store or the quarantine folder. If you connect an AI client to WinSight's MCP server, what a
tool returns (file paths included) goes to that client, which may send it on to its own service; see
"An AI client you connect" below. Turning the protection off stops the reading and removes the decoys.

### Network usage

This check reads the history behind Windows' own "Data usage" page: totals per application, without
addresses or content. WinSight does not read the name of your Wi-Fi network, keeps no copy of this
history, and only shows it when you run the check, or when an AI client you configured asks for it.
If you turn on the alert for new applications, it reads that history every minute while the dashboard runs, and
keeps the list of applications described above.

### Remote access

This check reads the names of the accounts in the Remote Desktop Users group, from the local account
database. It shows them in the report and the dashboard on this computer, and a reference or a report you
save keeps them.

### An AI client you connect

Nothing goes to an AI client unless you configure one to start `winsight mcp`. From then on, what a tool
returns goes to that client, and its own policy governs it. Paths inside your profile are shortened to a
placeholder. Command lines and the names of the accounts that may sign in remotely are left out, unless you
start the server with `WINSIGHT_MCP_ALLOW_SENSITIVE=1` and the call asks for them. The number of those
accounts is always given. Up to 0.16.5, their names were given without that choice.

### Files you export

A JSON, HTML or CSV report holds what the scan found: user names, program paths and, for startup items,
full command lines, which can contain a password somebody put there. Read it before you share it. The
HTML page has no script and loads nothing.

## The one thing that leaves your machine

**VirusTotal hash lookups - off by default, and only ever with your own API key.**

If you choose to enable it, WinSight sends a **SHA-256 hash** of a file to VirusTotal to ask whether
that hash is already known:

```
GET https://www.virustotal.com/api/v3/files/{sha256}
```

Being precise about this, because "we send a hash" is easy to say loosely:

- **File contents are never uploaded.** WinSight has no upload path. It reads a hash and asks about it.
- **It is opt-in.** No lookup happens until you enter a VirusTotal API key yourself.
- **It uses your key, not the maintainer's.** You create your own VirusTotal Community account. The
  project ships no key and pays for no quota on your behalf.
- **A hash is not nothing.** A file that is unique to you - a document, an internal build - has a hash
  unique to you, and asking about it tells VirusTotal that someone holds that file. This is why the
  feature is off until you switch it on.
- **Your API key is stored encrypted** with Windows DPAPI, scoped to your Windows user account, so
  another user on the same machine cannot read it.
- **The dashboard-stored key is not copied into the process environment.** An explicitly managed
  `WINSIGHT_VT_KEY` remains supported, but WinSight strips it from child processes it launches.

Once a hash reaches VirusTotal, VirusTotal's own privacy policy governs it, not this one:
<https://docs.virustotal.com/docs/please-give-me-some-privacy>.

Turn it off by clearing the API key in the dashboard's settings. If `WINSIGHT_VT_KEY` is set, remove
that variable too; it deliberately takes precedence. No valid key, no lookups.

Local crash reports can contain exception messages, stack traces and local paths. The VirusTotal key
is redacted and reports are truncated, but review a report yourself before sharing it.

## Links you click

The dashboard offers buttons that open Windows' own tools (Windows Security, Startup Apps, Firewall)
and, where relevant, a VirusTotal result page in your browser. Those are ordinary links: nothing is
sent until you click one, and then it is your browser making the request, not WinSight.

## Children

WinSight is a system administration tool, not directed at children, and collects no data from anyone.

## Your rights

Because WinSight holds no personal data about you, there is nothing to request access to, correct, or
erase - the local files listed above are on your own disk and under your own control. If you believe
otherwise, or you have a privacy question about the project, write to the address below.

## Who is responsible

| | |
|---|---|
| Maintainer | Clément Genest, trading as **eDeveloppe**, France |
| Website | <https://www.edeveloppe.com/> |
| Contact | <contact@edeveloppe.com> |
| Project | <https://github.com/ClementG91/winsight> |

## Changes

This policy is versioned in the repository like the rest of the project, so every change to it is a
commit with a date and an author. Material changes will be noted in [CHANGELOG.md](CHANGELOG.md).
