# PHP Structure & Code Analyzer for LLMs

A **zero-dependency, single-file** PHP static code and architecture analyzer (`PHP 5.6` → `8.x`) designed to turn codebases into compact, token-efficient context reports for LLMs (ChatGPT, Claude, Gemini, etc.).

Works out of the box via both **CLI** and an interactive **Web UI**—featuring receiver-aware call graphs, live LLM token estimation, Mermaid diagrams, multi-project workspace scanning, and deep framework awareness for **WordPress / WooCommerce**, **OpenCart (2.x / 3.x / 4.x)**, **Laravel**, and **Symfony**.

---

## Key Features

### Single-File & Broad Compatibility
* **No dependencies, no Composer required** — drop `structure-analyzer.php` anywhere and run.
* **PHP 5.6 through 8.x** compatible, including PHP 8 attributes (`#[...]`), enums, typed constants, arrow functions, and constructor promoted properties.
* **Multi-Root Support** — scan one or multiple project directories together in a unified report.

### Deep Static Analysis
* **PHP Tokenizer Engine (`token_get_all`)**: Extracts namespaces, `use` imports, includes, constants (with scalar literal resolution), classes/interfaces/traits/enums, properties, methods with exact line ranges (`@Lstart-Lend`), PHPDoc summaries & `@param`/`@return` types, globals, superglobals, exceptions (`throw`/`catch`), and `TODO`/`FIXME`/`BUG` markers.
* **Deep Mode Dataflow Summaries**: Generates 1-line method summaries showing inputs, errors, return shapes, and side effects.
* **Call Graph Generation**: Receiver-aware (`$this`, `self`, `static`, `parent`, static calls), namespace-aware, and OpenCart area-scoped (`admin`/`catalog`/`system`) with dynamic `$this->model_*` resolution.
* **Security & Operational Signals**: Detects crypto/sanitization functions, risky calls (`eval`, `unserialize`, `exec`, etc.), outbound HTTP requests (`wp_remote_*`, cURL, `file_get_contents` + SSL verification flags), queues/caches, and bootstrap guards.
* **Multi-Language Support**: Lightweight analyzers for **JS / JSX / TS / TSX / Vue** (imports, exports, symbols, WP JS hooks, `fetch`/`axios`/`$.ajax`/`apiFetch` calls), **SQL** (`CREATE TABLE`, columns, indexes, views, alters), **CSS / SCSS** (imports, custom properties, media queries), **Twig**, **TPL**, and **OCMOD / vQmod XML**.

### Framework & CMS Intelligence
* **WordPress & WooCommerce**: Parses plugin/theme headers, `add_action`/`add_filter` (resolving constants & summarizing inline closures), REST API route contracts (`methods`, `callback`, `permission_callback`, `args`), AJAX actions, shortcodes, CPTs/taxonomies/blocks, WP Cron schedules, options & defaults, transients, a **Meta Key Read/Write Matrix** (including WooCommerce HPOS), inline `dbDelta` SQL tables, capabilities, and nonces.
* **OpenCart 2.x / 3.x / 4.x**: Auto-detects core versions and extensions (`install.json`, `install.xml`), maps controller actions & JSON endpoints, `$this->load->*` dependencies, events, `hasPermission`/customer auth checks, `DB_PREFIX` tables, Twig/TPL templates, and OCMOD/vQmod patches.
* **Composer / NPM / Git**: Reads `composer.json` (PSR-4, dependencies, scripts), `package.json`, `.env.example` / `wp-config-sample.php` / `config-dist.php` keys (keys only—never secret values), and current Git branch + dirty working tree files.

### Token-Budget & Output Control
* **3 Detail Presets**: `compact` (minimal tokens), `standard` (balanced), `deep` (full PHPDoc types, hook removals, method dataflow).
* **4 Output Formats**: `md` (Markdown), `json`, `txt` (Plain Text), and standalone `html` with interactive Mermaid diagrams.
* **Interactive Web UI**: AJAX execution, live token counter, quick presets, interactive checkbox tree filter to exclude noisy paths, Mermaid file tree & call graph viewer, largest-file diagnostics, and dark/light theme.
* **Context Injection**: Embed key reference files (e.g., `README.md`, `composer.json`) directly at the end of the report while automatically blocking sensitive files.

---

## Quick Start

### 1. CLI Mode

```bash
# Basic Markdown report
php structure-analyzer.php /path/to/project > STRUCTURE.md

# Compact LLM-optimized report with prompt header
php structure-analyzer.php /path/to/project --preset=compact --prompt-header > CONTEXT.md

# Scan multiple directories into one workspace report
php structure-analyzer.php /path/to/plugin /path/to/theme --preset=standard > WORKSPACE.md

# Export standalone HTML with Mermaid diagrams
php structure-analyzer.php /path/to/project --format=html > report.html

# Filter extensions, exclude paths, and embed key reference files
php structure-analyzer.php /path/to/project \
  --ext=php,js,sql \
  --exclude=tests,*.min.js \
  --include-files=README.md,composer.json \
  --preset=deep > DEEP.md

```

### 2. Web UI Mode

Place `structure-analyzer.php` inside your local web server (e.g., Laragon, XAMPP, MAMP, Valet, Docker) and open it in your browser:

```text
http://localhost/structure-analyzer.php

```

> **Note:** By default, `local_only` is set to `true`, restricting web access strictly to `127.0.0.1` and `::1`.

---

## CLI Options

| Option | Default | Description |
| --- | --- | --- |
| `--format=md|txt|html|json` | `md` | Output report format |
| `--preset=compact|standard|deep` | `standard` | Detail level for LLM token budget |
| `--ext=php,js,sql` | *(all)* | Comma-separated list of file extensions to include |
| `--exclude=tests,*.min.js` | *(config)* | Exclude file/directory names or glob patterns |
| `--include-files=README.md` | *(none)* | Embed key reference files at the end of the report |
| `--depth=0` | `0` | Maximum directory traversal depth (`0` = unlimited) |
| `--max=600` | `600` | Max file size in KB to deep-analyze (larger files are listed only) |
| `--ascii` | `false` | Use ASCII tree connectors (`|--`, `+--`) instead of Unicode |
| `--prompt-header` | `false` | Prepend an LLM instruction guide at the top of the report |
| `--no-overview` | `false` | Hide the Overview section |
| `--no-symbols` | `false` | Disable PHP code analysis |
| `--no-other` | `false` | Disable JS/TS/SQL/CSS/Twig/TPL/OCMOD analysis |
| `--no-size` | `false` | Hide file sizes in the directory tree |
| `--no-calls` | `false` | Disable call graph generation |
| `--no-gitignore` | `false` | Do not apply `.gitignore` rules |
| `--help`, `-h` | — | Display CLI usage help |

---

## Configuration & Security

Edit the `$CONFIG` array at the top of `structure-analyzer.php` to customize defaults or harden remote usage:

```php
$CONFIG = array(
    'password'     => '',     // Plain text or password_hash() for Web UI login
    'local_only'   => true,   // Restrict Web UI to 127.0.0.1 / ::1
    'base_dir'     => '',     // Restrict scanning strictly inside this directory
    'max_parse_kb' => 600,    // Skip deep analysis for files larger than this (KB)
    'max_embed_kb' => 64,     // Max size per embedded reference file (KB)
    'max_nodes'    => 250,    // Max nodes rendered in Mermaid diagrams
    'markers'      => 'TODO|FIXME|HACK|NOTE|XXX|BUG|OPTIMIZE',
);

```

### Built-in Safeguards

* **Secret Protection**: Files matching `secret_files` (`.env*`, `wp-config.php`, `config.php`, `admin/config.php`, `*.pem`, `*.key`, `*.p12`, `id_rsa`) are blocked from context embedding and have their constant values suppressed during analysis.
* **Path Traversal Prevention**: Realpath resolution with optional `base_dir` sandboxing and automatic symlink skipping.
* **CSRF & Timing-Safe Auth**: Web UI enforces session-based CSRF tokens and supports `password_verify()` / `hash_equals()`.

> **Security Warning:** Do not expose this tool on a public server without disabling `local_only` deliberately, setting a strong `password_hash()` password, and locking `base_dir` to a safe directory.

---

## Requirements

* **PHP 5.6 – 8.x** with the standard `tokenizer` extension enabled (enabled by default in PHP).
* Optional: `git` CLI available in `PATH` (with `exec` enabled) for dirty working-tree file reporting.

---

## License

MIT License — feel free to use, modify, and share.
