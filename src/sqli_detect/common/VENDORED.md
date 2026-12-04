# Vendored code

Source: [bylee5/mysql-server-audit](https://github.com/bylee5/mysql-server-audit), commit `7fc8872` (2026-12-04), `src/server_audit/`. GPLv2, same as this project.

The two plugins can be loaded into the same mysqld, so the copied code lives in namespace `sqli_detect_vendor` (originally `server_audit`).

| File here | Original | Changes |
|---|---|---|
| `audit_log_writer.h`, `audit_log_writer.cc` | same names | Namespace `server_audit` → `sqli_detect_vendor`, include guard renamed, default file name `server_audit.log` → `sqli_detect.log`, variable names in messages (`server_audit_*` → `sqli_detect_*`). Logic unchanged. |
| `vendor_format.h`, `vendor_format.cc` | `audit_format.h`, `audit_format.cc` | Only `UserList`, `user_selected`, `user_from_general_user` and the credential masking. `user_selected` drops the proxy user argument. The masking (`append_escaped_mask_credentials` + `<secret>` replacement) becomes `append_masked`: same keywords and literal handling, but it writes the masked text without the CSV escaping and without a length limit (sqli_detect cuts the query first and escapes for JSON afterwards). Statement classification, header and timestamp code are not copied. |

Two pieces of `server_audit.cc` were reimplemented in `sqli_detect.cc` rather than copied: the current database lookup through the `mysql_thd_attributes` service (`current_db`) and the immutable user-filter snapshot swapped with an atomic pointer on `SET GLOBAL` (`rebuild_filters`).

When server_audit fixes a bug in these parts, apply the fix here and add a line below.

## Changes since the copy

(none)
