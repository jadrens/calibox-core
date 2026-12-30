---
title: Configuration file API
sidebar_label: Config file
sidebar_position: 3.025
description: Read, validate and atomically replace the startup YAML configuration file.
tag: API
---

# Configuration file API

Reads, checks and replaces the startup YAML file on disk. Used by the server dashboard.

Because the file holds every credential of the server, these endpoints are off by default. Both a non-empty `secret` and `manage: true` must be set in [`api`](/docs/config/api/), or all three endpoints answer `403`. The core never writes the file's content to logs.

## `GET /config/file`

Reads the startup configuration file from disk. If the startup path is a symlink, the target file is read.

```sh
curl -H "Authorization: Bearer $CALIBOX_SECRET" http://127.0.0.1:19090/config/file
```

```json
{
  "content": "version: 2\napi:\n  enable: true\n...",
  "revision": "3b5e9a2c4f8d...",
  "writable": true
}
```

| Field | Type | Description |
| --- | --- | --- |
| `content` | string | Current UTF-8 text of the file |
| `revision` | string | Lowercase SHA-256 hex digest of the file's bytes |
| `writable` | boolean | Whether the core process can write to the file |

## `POST /config/file/check`

Validates a YAML string without changing the file or the running core. Uses the same checks as `--check` for the startup file, including version conversion and relative path resolution from the startup file's directory, plus the lockout checks below.

```sh
curl -X POST -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"content":"version: 2\n..."}' \
  http://127.0.0.1:19090/config/file/check
```

| Body field | Type | Description |
| --- | --- | --- |
| `content` | string | Full YAML configuration text to validate |

| Status | Meaning |
| --- | --- |
| `204` | Configuration is valid |
| `400` | Malformed request body or invalid configuration. `message` gives the reason without credentials |
| `403` | `api.secret` is unset or `api.manage` is `false` |

## `PUT /config/file`

Validates the new text, replaces the startup configuration file on disk, and optionally reloads the core. Concurrent writes are serialized.

```sh
curl -X PUT -H "Authorization: Bearer $CALIBOX_SECRET" \
  -d '{"content":"version: 2\n...","revision":"3b5e9a2c4f8d...","apply":true}' \
  http://127.0.0.1:19090/config/file
```

| Body field | Type | Description |
| --- | --- | --- |
| `content` | string | New full YAML configuration text |
| `revision` | string | `revision` from the last read or write |
| `apply` | boolean | Whether to reload the core right away |

```json
{
  "revision": "91c4e07a12bd..."
}
```

| Status | Meaning |
| --- | --- |
| `200` | Written to disk (and running when `apply` is `true`). Returns the new `revision` |
| `400` | Malformed body, validation failed, or lockout protection triggered. File and running core stay unchanged |
| `403` | `api.secret` is unset or `api.manage` is `false` |
| `409` | The file on disk no longer has the given `revision` |
| `500` | Writing failed, or reloading failed (the previous file and listeners are restored) |

**Write and reload behavior**

- **Lockout protection**: Content that turns off `api.enable`, turns off `api.manage` or removes `api.secret` is rejected so a panel cannot lock its operator out by mistake. Edit the file on disk to turn those options off.
- **Backup and permissions**: The previous bytes are saved to `<file>.bak` with the same permissions. The file is replaced atomically through a private temporary file in the same directory, keeping mode and owner, and falls back to writing in place when the directory is not writable or the file is bind-mounted. Symlinks are followed rather than overwritten. When the original file is private, neither the temporary file nor the backup is ever created readable by other users.
- **Reload and rollback**: `apply: true` reloads the startup file like `PUT /configs`, which [rebuilds the listeners](/docs/other/webapi/requests/#changes-that-rebuild-the-listeners) and disconnects clients. If starting the new listeners fails, the core keeps the previous listeners, restores the old configuration file on disk, and returns `500` with the sanitized reason.
