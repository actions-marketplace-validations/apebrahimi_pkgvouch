# pkgvouch Policies Reference

`pkgvouch` loads `.pkgvouch.toml` from the repository workspace root.

## Profiles

| Profile | `min_package_age_hours` | Install Scripts | Provenance Override | Blocking Exit |
| --- | --- | --- | --- | --- |
| `strict` | `168` (7 days) | Blocks all (`low`, `high`, `critical`) | No | Yes |
| `balanced` (default) | `72` (3 days) | Blocks `high` and `critical`; allows benign `low` | Yes (npm SLSA, PyPI PEP 740, Go sumdb) | Yes |
| `audit` | `72` | Logs findings only | Yes | No (exit `0`) |

## Example `.pkgvouch.toml`

```toml
mode = "balanced"
min_package_age_hours = 72
block_install_scripts = false
require_provenance_for_new_packages = true
inspect_archives = true
timeout_ms = 2500
private_scopes = ["@acme/"]

[[allow]]
ecosystem = "pypi"
name = "internal-helper"
reason = "Audited internal release pending maturity window"
expires_at = "2027-06-01T00:00:00Z"
```

Expired `[[allow]]` entries are ignored automatically.
