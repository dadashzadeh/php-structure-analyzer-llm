<?php
/**
 * PHP Structure & Code Analyzer for LLMs — single file, PHP 5.6 -> 8.x
 *
 * Web : Open in browser (local only by default)
 * CLI : php structure-analyzer.php /path [options] > STRUCTURE.md
 *
 * CLI Options:
 *   --format=md|txt|html|json       Output format (default: md)
 *   --preset=compact|standard|deep  Detail level for LLM token budget (default: standard)
 *   --ext=php,js,sql                Include only these extensions
 *   --exclude=tests,*.min.js        Exclude names or glob patterns (comma-separated)
 *   --include-files=README.md       Embed key file contents at end of report
 *   --depth=0                       Max directory depth (0 = unlimited)
 *   --max=512                       Max file size in KB to analyze (default: 512)
 *   --ascii                         Use ASCII tree connectors
 *   --prompt-header                 Prepend an LLM instruction header
 *   --no-symbols                    Disable PHP code analysis
 *   --no-overview                   Hide the Overview section
 *   --no-other                      Disable JS/TS/SQL/CSS analysis
 *   --no-size                       Hide file sizes in tree
 *   --no-calls                      Disable call graph
 *   --no-gitignore                  Do not read .gitignore rules
 *   --help                          Show usage help
 */

@ini_set('max_execution_time', '300');
@ini_set('memory_limit', '512M');
@ini_set('pcre.backtrack_limit', '5000000');

/**
 * Global analyzer configuration with OpenCart 2/3/4 defaults.
 */
$CONFIG = array(
    'password'     => '',       // Set a password or password_hash() for online servers
    'local_only'   => true,     // Allow only 127.0.0.1 / ::1 when true
    'base_dir'     => '',       // If non-empty, restrict scanning strictly inside this directory
    'ignore_dirs'  => array(
        '.git', 'node_modules', 'vendor', '.svn', '.hg', '.idea', '.vscode', '__MACOSX',
        '.cache', '.next', '.nuxt', 'dist', 'build', 'coverage'
    ),
    'ignore_files' => array(
        '.DS_Store', 'Thumbs.db', '.gitattributes',
        'package-lock.json', 'yarn.lock', 'pnpm-lock.yaml', 'composer.lock'
    ),
    'ignore_globs' => array(
        '*.min.js', '*.min.css', '*.map', '*.log', '*.bak', '*.swp',
        'image/cache/*', '*/image/cache/*',
        'system/storage/cache/*', '*/system/storage/cache/*',
        'system/storage/logs/*', '*/system/storage/logs/*',
        'system/storage/modification/*', '*/system/storage/modification/*',
        'system/storage/session/*', '*/system/storage/session/*',
        'storage/cache/*', '*/storage/cache/*',
        'storage/logs/*', '*/storage/logs/*',
        'storage/modification/*', '*/storage/modification/*',
        'storage/session/*', '*/storage/session/*',
        'vqmod/vqcache/*', '*/vqmod/vqcache/*'
    ),
    'secret_files' => array(
        '.env', '.env.local', '.env.production', 'wp-config.php',
        'config.php', 'admin/config.php', '*/config.php', '*/admin/config.php',
        '*.pem', '*.key', '*.p12', 'id_rsa'
    ),
    'max_parse_kb' => 600,      // Files larger than this are listed but skipped from deep analysis
    'max_embed_kb' => 64,       // Max size per embedded context file
    'max_nodes'    => 250,      // Max nodes for Mermaid diagrams
    'markers'      => 'TODO|FIXME|HACK|NOTE|XXX|BUG|OPTIMIZE',
);

/* ============================ Helpers ============================ */

function fs_h($s) {
    $f = ENT_QUOTES | (defined('ENT_SUBSTITUTE') ? ENT_SUBSTITUTE : 0);
    return htmlspecialchars((string)$s, $f, 'UTF-8');
}

function fs_size($b) {
    $b = (float)$b;
    $u = array('B', 'KB', 'MB', 'GB', 'TB');
    $i = 0;
    while ($b >= 1024 && $i < 4) { $b /= 1024; $i++; }
    return ($i ? round($b, 2) : (int)$b) . ' ' . $u[$i];
}

function fs_split($s) {
    $a = array();
    foreach (explode(',', (string)$s) as $x) {
        $x = trim($x);
        if ($x !== '') $a[] = $x;
    }
    return $a;
}

function fs_tk($name) {
    return defined($name) ? constant($name) : -1;
}

function fs_est_tokens($text) {
    $len = strlen((string)$text);
    if ($len === 0) return 0;
    return (int)ceil($len / 4);
}

function fs_mermaid_esc($s) {
    $s = str_replace(array("\r", "\n", "\t"), ' ', (string)$s);
    $s = str_replace(array('"', "'", '[', ']', '(', ')', '{', '}', '<', '>', ';', '|', '`'), array('', '', ' ', ' ', ' ', ' ', ' ', ' ', '', '', ',', '/', ''), $s);
    $s = trim(preg_replace('/\s+/', ' ', $s));
    if (strlen($s) > 80) $s = substr($s, 0, 77) . '...';
    return $s === '' ? 'item' : $s;
}

function fs_glob_match($pattern, $value) {
    $pattern = str_replace('\\', '/', $pattern);
    $value   = str_replace('\\', '/', $value);
    if (function_exists('fnmatch')) {
        $flags = (DIRECTORY_SEPARATOR === '\\') ? FNM_CASEFOLD : 0;
        return fnmatch($pattern, $value, $flags);
    }
    $re = preg_quote($pattern, '#');
    $re = str_replace(array('\*', '\?'), array('.*', '.'), $re);
    $mod = (DIRECTORY_SEPARATOR === '\\') ? 'i' : '';
    return (bool)preg_match('#^' . $re . '$#' . $mod, $value);
}

function fs_is_secret_file($relPath, $cfg) {
    $base = basename($relPath);
    foreach ($cfg['secret_files'] as $pat) {
        if (fs_glob_match($pat, $base) || fs_glob_match($pat, $relPath)) return true;
    }
    return false;
}

function fs_load_gitignore($root) {
    $rules = array();
    $gi = $root . DIRECTORY_SEPARATOR . '.gitignore';
    if (!is_file($gi) || is_link($gi)) return $rules;
    $lines = @file($gi, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
    if (!$lines) return $rules;
    foreach ($lines as $line) {
        $line = trim($line);
        if ($line === '' || $line[0] === '#' || $line[0] === '!') continue;
        $dirOnly = false;
        if (substr($line, -1) === '/') {
            $dirOnly = true;
            $line = rtrim($line, '/');
        }
        $anchored = ($line !== '' && $line[0] === '/');
        $line = ltrim($line, '/');
        if ($line === '') continue;
        $rules[] = array('pat' => $line, 'dir' => $dirOnly, 'anchored' => $anchored);
    }
    return $rules;
}

function fs_opts($in, $cfg) {
    $f = isset($in['format']) ? strtolower(trim($in['format'])) : 'md';
    $d = isset($in['detail']) ? strtolower(trim($in['detail'])) : 'standard';
    $o = array();
    $o['format']        = in_array($f, array('md', 'txt', 'html', 'json'), true) ? $f : 'md';
    $o['detail']        = in_array($d, array('compact', 'standard', 'deep'), true) ? $d : 'standard';
    $o['symbols']       = !empty($in['symbols']);
    $o['other']         = !empty($in['other']);
    $o['size']          = !empty($in['size']);
    $o['calls']         = !empty($in['calls']);
    $o['ascii']         = !empty($in['ascii']);
    $o['gitignore']     = !empty($in['gitignore']);
    $o['prompt_header'] = !empty($in['prompt_header']);
    $o['overview']      = !empty($in['overview']);
    $o['depth']         = isset($in['depth']) ? max(0, (int)$in['depth']) : 0;
    $o['max_kb']        = isset($in['max_kb']) && (int)$in['max_kb'] > 0 ? (int)$in['max_kb'] : $cfg['max_parse_kb'];
    $o['max_embed_kb']  = $cfg['max_embed_kb'];
    $o['exts']          = array();
    foreach (fs_split(isset($in['ext']) ? $in['ext'] : '') as $e) {
        $o['exts'][strtolower(ltrim($e, '.'))] = true;
    }

    $dirs  = $cfg['ignore_dirs'];
    $files = $cfg['ignore_files'];
    $globs = $cfg['ignore_globs'];
    foreach (fs_split(isset($in['exclude']) ? $in['exclude'] : '') as $e) {
        if (strpos($e, '*') !== false || strpos($e, '?') !== false || strpos($e, '/') !== false) {
            $globs[] = $e;
        } else {
            $dirs[] = $e;
            $files[] = $e;
        }
    }
    $o['ign_dirs']      = array_flip($dirs);
    $o['ign_files']     = array_flip($files);
    $o['ign_globs']     = $globs;
    $o['git_rules']     = array();
    $o['exclude_paths'] = array();
    if (!empty($in['exclude_paths'])) {
        $rawEx = is_array($in['exclude_paths']) ? $in['exclude_paths'] : fs_split($in['exclude_paths']);
        foreach ($rawEx as $ep) {
            $ep = trim(str_replace('\\', '/', $ep), '/');
            if ($ep !== '') $o['exclude_paths'][$ep] = true;
        }
    }
    $o['include_files'] = fs_split(isset($in['include_files']) ? $in['include_files'] : '');
    $o['markers']       = $cfg['markers'];
    $o['max_nodes']     = $cfg['max_nodes'];

    if ($o['ascii']) {
        $o['c_mid'] = '|-- '; $o['c_last'] = '+-- '; $o['c_pipe'] = '|   ';
    } else {
        $o['c_mid'] = '├── '; $o['c_last'] = '└── '; $o['c_pipe'] = '│   ';
    }
    return $o;
}

function fs_is_ignored($name, $relPath, $isDir, $o) {
    if (isset($o['exclude_paths'][$relPath])) return true;
    if ($isDir && isset($o['ign_dirs'][$name])) return true;
    if (!$isDir && isset($o['ign_files'][$name])) return true;

    foreach ($o['ign_globs'] as $pat) {
        if (strpos($pat, '/') !== false) {
            if (fs_glob_match(ltrim($pat, '/'), $relPath)) return true;
        } else {
            if (fs_glob_match($pat, $name)) return true;
        }
    }
    foreach ($o['git_rules'] as $gr) {
        if ($gr['dir'] && !$isDir) continue;
        $pat = $gr['pat'];
        if ($gr['anchored'] || strpos($pat, '/') !== false) {
            if (fs_glob_match($pat, $relPath)) return true;
        } else {
            if (fs_glob_match($pat, $name)) return true;
        }
    }
    return false;
}

/* ============================ Path Security ============================ */

function fs_resolve_path($raw, $cfg) {
    $raw = trim((string)$raw, " \t\r\n\"'");
    if ($raw === '') return false;
    $p = realpath($raw);
    if ($p === false || !is_dir($p)) return false;
    if ($cfg['base_dir'] !== '') {
        $b = realpath($cfg['base_dir']);
        if ($b === false) return false;
        $pCmp = (DIRECTORY_SEPARATOR === '\\') ? strtolower($p) : $p;
        $bCmp = (DIRECTORY_SEPARATOR === '\\') ? strtolower($b) : $b;
        $bPref = rtrim($bCmp, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;
        if ($pCmp !== rtrim($bCmp, DIRECTORY_SEPARATOR) && strpos($pCmp, $bPref) !== 0) {
            return false;
        }
    }
    return $p;
}

/**
 * Resolve one or multiple project directory paths safely.
 * Accepts an array of paths or a string separated by newlines or "|".
 *
 * @param array|string $rawInput
 * @param array        $cfg
 * @return array List of resolved entries: array('path' => string, 'alias' => string)
 */
function fs_resolve_paths($rawInput, $cfg) {
    $items = array();
    if (is_array($rawInput)) {
        foreach ($rawInput as $item) {
            foreach (preg_split('/[\r\n|]+/', (string)$item) as $part) {
                $part = trim($part);
                if ($part !== '') $items[] = $part;
            }
        }
    } else {
        foreach (preg_split('/[\r\n|]+/', (string)$rawInput) as $part) {
            $part = trim($part);
            if ($part !== '') $items[] = $part;
        }
    }

    $resolved = array();
    $seenReal = array();
    $usedAlias = array();

    foreach ($items as $raw) {
        $real = fs_resolve_path($raw, $cfg);
        if ($real === false) continue;
        $cmp = (DIRECTORY_SEPARATOR === '\\') ? strtolower($real) : $real;
        if (isset($seenReal[$cmp])) continue;
        $seenReal[$cmp] = true;

        $base = basename($real);
        if ($base === '' || $base === DIRECTORY_SEPARATOR) $base = 'root';
        $alias = $base;
        $idx = 2;
        while (isset($usedAlias[strtolower($alias)])) {
            $alias = $base . '_' . $idx;
            $idx++;
        }
        $usedAlias[strtolower($alias)] = true;
        $resolved[] = array('path' => $real, 'alias' => $alias);
    }

    return $resolved;
}

/**
 * Detect OpenCart application area from a relative file path.
 * Used to disambiguate identical class names across admin/catalog in OC 2.x & 3.x.
 *
 * @param string $relPath
 * @return string One of 'admin', 'catalog', 'system', or ''
 */
function fs_oc_area_from_rel($relPath) {
    $norm = '/' . trim(str_replace('\\', '/', $relPath), '/') . '/';
    if (strpos($norm, '/admin/') !== false) return 'admin';
    if (strpos($norm, '/catalog/') !== false) return 'catalog';
    if (strpos($norm, '/system/') !== false) return 'system';
    return '';
}

/* ============================ Scanner (single pass) ============================ */

function fs_scan($dir, $o, $level, $relBase, &$stats) {
    $res = array('size' => 0, 'kids' => array(), 'truncated' => false);
    $names = @scandir($dir);
    if ($names === false) return $res;

    $dirs = array();
    $files = array();
    $sep = DIRECTORY_SEPARATOR;

    foreach ($names as $e) {
        if ($e === '.' || $e === '..') continue;
        $full = $dir . $sep . $e;
        $rel  = ($relBase === '') ? $e : ($relBase . '/' . $e);

        if (is_link($full)) {
            $stats['symlinks_skipped']++;
            continue;
        }
        if (is_dir($full)) {
            if (!fs_is_ignored($e, $rel, true, $o)) $dirs[] = array($e, $full, $rel);
        } else {
            if (fs_is_ignored($e, $rel, false, $o)) continue;
            $ext = strtolower(pathinfo($e, PATHINFO_EXTENSION));
            if ($o['exts'] && !isset($o['exts'][$ext])) continue;
            $files[] = array($e, $full, $rel, $ext);
        }
    }

    usort($dirs,  'fs_cmp_entry');
    usort($files, 'fs_cmp_entry');

    foreach ($dirs as $d) {
        $e = $d[0]; $p = $d[1]; $rel = $d[2];
        $hitDepth = ($o['depth'] > 0 && $level >= $o['depth']);
        $sub = $hitDepth
            ? array('size' => 0, 'kids' => array(), 'truncated' => true)
            : fs_scan($p, $o, $level + 1, $rel, $stats);

        // Fix: do NOT drop directory when depth limit was reached even if ext filter is set
        if ($o['exts'] && !$sub['kids'] && !$sub['truncated']) continue;

        $stats['total_dirs']++;
        $res['size'] += $sub['size'];
        $res['kids'][] = array(
            'n' => $e, 'd' => true, 's' => $sub['size'], 'p' => $p, 'rel' => $rel,
            'truncated' => $sub['truncated'], 'kids' => $sub['kids'],
        );
    }

    foreach ($files as $f) {
        $e = $f[0]; $p = $f[1]; $rel = $f[2]; $ext = $f[3];
        $s = (int)@filesize($p);
        $res['size'] += $s;
        $stats['total_files']++;
        $stats['total_size'] += $s;
        $ek = ($ext !== '') ? $ext : '(none)';
        if (!isset($stats['by_ext'][$ek])) $stats['by_ext'][$ek] = array('count' => 0, 'size' => 0);
        $stats['by_ext'][$ek]['count']++;
        $stats['by_ext'][$ek]['size'] += $s;
        $stats['all_sizes'][] = array('rel' => $rel, 'size' => $s);

        $res['kids'][] = array(
            'n' => $e, 'd' => false, 's' => $s, 'p' => $p, 'rel' => $rel, 'ext' => $ext, 'kids' => array(),
        );
    }
    return $res;
}

function fs_cmp_entry($a, $b) {
    return strnatcasecmp($a[0], $b[0]);
}

function fs_tree_lines(&$buf, $kids, $o, $prefix) {
    $n = count($kids);
    $i = 0;
    foreach ($kids as $k) {
        $i++;
        $last = ($i === $n);
        $label = $k['n'] . ($k['d'] ? '/' : '');
        if (!empty($k['truncated'])) $label .= ' ...';
        $line = $prefix . ($last ? $o['c_last'] : $o['c_mid']) . $label;
        if ($o['size'] && empty($k['truncated'])) $line .= '  [' . fs_size($k['s']) . ']';
        $buf[] = $line;
        if ($k['kids']) {
            fs_tree_lines($buf, $k['kids'], $o, $prefix . ($last ? '    ' : $o['c_pipe']));
        }
    }
}

/**
 * Collect PHP and supported non-PHP files (including OpenCart Twig, TPL, and OCMOD XML).
 */
function fs_collect_files($kids, &$phpAcc, &$otherAcc) {
    foreach ($kids as $k) {
        if ($k['d']) {
            if ($k['kids']) fs_collect_files($k['kids'], $phpAcc, $otherAcc);
        } else {
            $ext = isset($k['ext']) ? $k['ext'] : strtolower(pathinfo($k['n'], PATHINFO_EXTENSION));
            if (in_array($ext, array('php', 'phtml', 'inc'), true)) {
                $phpAcc[] = $k;
            } elseif (in_array($ext, array('js', 'jsx', 'ts', 'tsx', 'mjs', 'cjs', 'vue', 'sql', 'css', 'scss', 'twig', 'tpl', 'xml'), true)) {
                $otherAcc[] = $k;
            }
        }
    }
}

function fs_mermaid_tree($kids, &$lines, &$id, $parent, $limit) {
    foreach ($kids as $k) {
        if ($id >= $limit) {
            $lines[] = '  ' . $parent . ' --> nmore["... truncated"]';
            return;
        }
        $id++;
        $me = 'n' . $id;
        $label = fs_mermaid_esc($k['n'] . ($k['d'] ? '/' : ''));
        $lines[] = '  ' . $parent . ' --> ' . $me . '["' . $label . '"]';
        if ($k['kids']) fs_mermaid_tree($k['kids'], $lines, $id, $me, $limit);
    }
}

function fs_compact_tree_nodes($kids, $maxDepth = 5, $cur = 1) {
    $out = array();
    foreach ($kids as $k) {
        $node = array('n' => $k['n'], 'rel' => $k['rel'], 'd' => $k['d'], 's' => $k['s']);
        if ($k['d'] && $k['kids'] && $cur < $maxDepth) {
            $node['kids'] = fs_compact_tree_nodes($k['kids'], $maxDepth, $cur + 1);
        }
        $out[] = $node;
    }
    return $out;
}

/* ============================ Project Metadata & Dependencies ============================ */

function fs_header_info($file) {
    if (is_link($file)) return array();
    $fh = @fopen($file, 'rb');
    if (!$fh) return array();
    $head = fread($fh, 8192);
    fclose($fh);
    $keys = array(
        'Plugin Name', 'Theme Name', 'Description', 'Version', 'Author', 'Text Domain',
        'Requires at least', 'Requires PHP', 'WC requires at least', 'WC tested up to', 'Requires Plugins'
    );
    $info = array();
    foreach ($keys as $k) {
        if (preg_match('/^[ \t\/*#@]*' . preg_quote($k, '/') . ':(.*)$/mi', $head, $m)) {
            $v = trim($m[1]);
            if ($v !== '') $info[$k] = $v;
        }
    }
    return $info;
}

/**
 * Detect project type (OpenCart 2/3/4, WordPress, Laravel, Symfony, etc.), metadata, signals, and dependencies.
 */
function fs_project_meta($root) {
    $type = 'PHP Project';
    $meta = array();
    $signals = array();
    $deps = array(
        'composer' => array(),
        'npm'      => array(),
        'env_keys' => array(),
    );
    $sep = DIRECTORY_SEPARATOR;

    // 1. OpenCart Core detection (2.x / 3.x / 4.x)
    $ocIndex = $root . $sep . 'index.php';
    $hasOcCoreDirs = is_dir($root . $sep . 'catalog') && is_dir($root . $sep . 'system');
    if (is_file($ocIndex) && !is_link($ocIndex) && @filesize($ocIndex) < 128 * 1024) {
        $idxHead = @file_get_contents($ocIndex, false, null, 0, 4096);
        if ($idxHead && preg_match('/define\s*\(\s*[\'"]VERSION[\'"]\s*,\s*[\'"]([^\'"]+)[\'"]\s*\)/', $idxHead, $vm)) {
            $ocVer = trim($vm[1]);
            if ($hasOcCoreDirs || stripos($idxHead, 'startup.php') !== false || stripos($idxHead, 'DIR_SYSTEM') !== false) {
                $major = substr($ocVer, 0, 1);
                $type = 'OpenCart ' . $major . '.x Project';
                $meta['OpenCart Version'] = $ocVer;
            }
        }
    }

    // 2. OpenCart 4.x Extension detection (install.json)
    $ocInstallJson = $root . $sep . 'install.json';
    if ($type === 'PHP Project' && is_file($ocInstallJson) && !is_link($ocInstallJson) && @filesize($ocInstallJson) < 128 * 1024) {
        $ij = @json_decode(@file_get_contents($ocInstallJson), true);
        if (is_array($ij) && isset($ij['name'])) {
            $type = 'OpenCart 4.x Extension';
            $meta['Extension Name'] = $ij['name'];
            if (!empty($ij['version'])) $meta['Version'] = $ij['version'];
            if (!empty($ij['author']))  $meta['Author'] = $ij['author'];
            if (!empty($ij['link']))    $meta['Link'] = $ij['link'];
        }
    }

    // 3. OpenCart 2.x / 3.x Extension or Standalone Admin/Catalog directory detection
    if ($type === 'PHP Project') {
        $normRoot = '/' . trim(str_replace('\\', '/', $root), '/') . '/';
        $hasUpload = is_dir($root . $sep . 'upload' . $sep . 'admin') || is_dir($root . $sep . 'upload' . $sep . 'catalog');
        $hasMvc = is_dir($root . $sep . 'controller') && (is_dir($root . $sep . 'model') || is_dir($root . $sep . 'view'));
        $hasInstallXml = is_file($root . $sep . 'install.xml');
        $inOcSubdir = (bool)preg_match('#/(catalog|admin)/(controller|model|view|language)/#i', $normRoot);
        if ($hasUpload || $hasInstallXml) {
            $type = 'OpenCart 2.x/3.x Extension';
        } elseif ($hasMvc || $inOcSubdir) {
            $type = 'OpenCart Module / Area';
        }
    }

    // 4. OpenCart config-dist.php keys only (never read values or live config.php)
    foreach (array('config-dist.php', 'admin' . $sep . 'config-dist.php') as $cf) {
        $cp = $root . $sep . $cf;
        if (is_file($cp) && !is_link($cp) && @filesize($cp) < 128 * 1024) {
            $c = @file_get_contents($cp);
            if ($c && preg_match_all('/define\s*\(\s*[\'"]([A-Z0-9_]+)[\'"]/', $c, $mm)) {
                foreach ($mm[1] as $k) $deps['env_keys'][] = $k;
            }
        }
    }

    // 5. WordPress Theme
    if ($type === 'PHP Project') {
        $theme = $root . $sep . 'style.css';
        if (is_file($theme) && !is_link($theme)) {
            $h = fs_header_info($theme);
            if (isset($h['Theme Name'])) { $type = 'WordPress Theme'; $meta = $h; }
        }
    }

    // 6. WordPress Plugin
    if ($type === 'PHP Project' && !$meta) {
        $ls = @scandir($root);
        if ($ls) {
            foreach ($ls as $f) {
                if (!preg_match('/\.php$/i', $f)) continue;
                $h = fs_header_info($root . $sep . $f);
                if (isset($h['Plugin Name'])) { $type = 'WordPress Plugin'; $meta = $h; break; }
            }
        }
    }

    // 7. Project-level quality & lifecycle signals + README detection
    $readmeFile = '';
    $rootEntries = @scandir($root);
    if ($rootEntries) {
        foreach ($rootEntries as $re) {
            if (preg_match('/^readme[\w.\-]*\.(md|txt)$/i', $re) && is_file($root . $sep . $re) && !is_link($root . $sep . $re)) {
                $readmeFile = $re;
                if (strtolower($re) === 'readme.md') break;
            }
        }
    }
    $checkMap = array(
        'uninstall.php'      => is_file($root . $sep . 'uninstall.php'),
        'composer.json'      => is_file($root . $sep . 'composer.json'),
        'package.json'       => is_file($root . $sep . 'package.json'),
        'phpunit.xml'        => is_file($root . $sep . 'phpunit.xml') || is_file($root . $sep . 'phpunit.xml.dist'),
        'tests/'             => is_dir($root . $sep . 'tests') || is_dir($root . $sep . 'test'),
        '.github/workflows'  => is_dir($root . $sep . '.github' . $sep . 'workflows'),
        'README'             => ($readmeFile !== ''),
    );
    foreach ($checkMap as $label => $exists) {
        $signals[$label] = $exists ? true : false;
    }

    // 8. composer.json
    $compFile = $root . $sep . 'composer.json';
    if (is_file($compFile) && !is_link($compFile) && @filesize($compFile) < 512 * 1024) {
        $json = @json_decode(@file_get_contents($compFile), true);
        if (is_array($json)) {
            if (!empty($json['name'])) $deps['composer']['name'] = $json['name'];
            if (!empty($json['description']) && !isset($meta['Description'])) $meta['Description'] = $json['description'];
            if (!empty($json['require']) && is_array($json['require'])) {
                $deps['composer']['require'] = $json['require'];
                if ($type === 'PHP Project') {
                    if (isset($json['require']['laravel/framework'])) $type = 'Laravel Project';
                    elseif (isset($json['require']['symfony/framework-bundle'])) $type = 'Symfony Project';
                    else $type = 'Composer PHP Project';
                }
            }
            if (!empty($json['require-dev']) && is_array($json['require-dev'])) {
                $deps['composer']['require-dev'] = array_keys($json['require-dev']);
            }
            if (!empty($json['autoload']['psr-4']) && is_array($json['autoload']['psr-4'])) {
                $deps['composer']['psr-4'] = $json['autoload']['psr-4'];
            }
            if (!empty($json['scripts']) && is_array($json['scripts'])) {
                $deps['composer']['scripts'] = array_keys($json['scripts']);
            }
        }
    }

    // 9. package.json
    $pkgFile = $root . $sep . 'package.json';
    if (is_file($pkgFile) && !is_link($pkgFile) && @filesize($pkgFile) < 512 * 1024) {
        $json = @json_decode(@file_get_contents($pkgFile), true);
        if (is_array($json)) {
            if (!empty($json['name'])) $deps['npm']['name'] = $json['name'];
            if (!empty($json['version'])) $deps['npm']['version'] = $json['version'];
            if (!empty($json['scripts']) && is_array($json['scripts'])) $deps['npm']['scripts'] = $json['scripts'];
            if (!empty($json['dependencies']) && is_array($json['dependencies'])) $deps['npm']['dependencies'] = $json['dependencies'];
            if (!empty($json['devDependencies']) && is_array($json['devDependencies'])) $deps['npm']['devDependencies'] = array_keys($json['devDependencies']);
            if ($type === 'PHP Project' && !$deps['composer']) $type = 'JavaScript / Node Project';
        }
    }

    // 10. .env.example / wp-config-sample.php (KEYS ONLY)
    foreach (array('.env.example', '.env.dist', '.env.sample') as $ef) {
        $ep = $root . $sep . $ef;
        if (is_file($ep) && !is_link($ep) && @filesize($ep) < 128 * 1024) {
            $lines = @file($ep, FILE_IGNORE_NEW_LINES | FILE_SKIP_EMPTY_LINES);
            if ($lines) {
                foreach ($lines as $l) {
                    $l = trim($l);
                    if ($l === '' || $l[0] === '#') continue;
                    if (preg_match('/^([A-Z0-9_]+)\s*=/', $l, $m)) $deps['env_keys'][] = $m[1];
                }
            }
        }
    }
    $wpSample = $root . $sep . 'wp-config-sample.php';
    if (is_file($wpSample) && !is_link($wpSample) && @filesize($wpSample) < 128 * 1024) {
        $c = @file_get_contents($wpSample);
        if ($c && preg_match_all('/define\s*\(\s*[\'"]([A-Z0-9_]+)[\'"]/', $c, $mm)) {
            foreach ($mm[1] as $k) $deps['env_keys'][] = $k;
        }
    }
    $deps['env_keys'] = array_values(array_unique($deps['env_keys']));

    return array('type' => $type, 'meta' => $meta, 'deps' => $deps, 'signals' => $signals, 'readme' => $readmeFile);
}

/* ============================ PHP Code Analyzer ============================ */

function fs_next($t, $i, $skip) {
    $n = count($t);
    for ($j = $i + 1; $j < $n; $j++) {
        if (is_array($t[$j]) && isset($skip[$t[$j][0]])) continue;
        return $j;
    }
    return -1;
}

function fs_prev($t, $i, $skip) {
    for ($j = $i - 1; $j >= 0; $j--) {
        if (is_array($t[$j]) && isset($skip[$t[$j][0]])) continue;
        return $j;
    }
    return -1;
}

function fs_txt($x) { return is_array($x) ? $x[1] : $x; }

function fs_doc_summary($doc) {
    if ($doc === '') return '';
    foreach (preg_split('/\r?\n/', $doc) as $l) {
        $l = trim(preg_replace('/^\s*(\/\*\*|\*\/|\*)+/', '', $l));
        if ($l !== '' && $l[0] !== '@') return $l;
    }
    return '';
}

/**
 * Extract compact @param and @return types from a PHPDoc block (used in deep mode).
 */
function fs_doc_types($doc) {
    if ($doc === '') return '';
    $params = array();
    if (preg_match_all('/@param\s+([^\s]+)(?:\s+(\$[A-Za-z0-9_]+))?/', $doc, $pm, PREG_SET_ORDER)) {
        foreach (array_slice($pm, 0, 6) as $p) {
            $params[] = $p[1] . (!empty($p[2]) ? (' ' . $p[2]) : '');
        }
    }
    $ret = '';
    if (preg_match('/@return\s+([^\s]+)/', $doc, $rm)) {
        $ret = $rm[1];
    }
    if (!$params && $ret === '') return '';
    $parts = array();
    if ($params) $parts[] = implode(', ', $params);
    if ($ret !== '') $parts[] = '=> ' . $ret;
    return '{' . implode(' ', $parts) . '}';
}

/**
 * Extract balanced argument text starting at an opening "(" offset in PHP code.
 */
function fs_extract_call_args($code, $openPos, $maxScan = 2000) {
    $len = strlen($code);
    if ($openPos < 0 || $openPos >= $len || $code[$openPos] !== '(') return '';
    $endLimit = min($len, $openPos + $maxScan);
    $depth = 0;
    $inStr = '';
    $escaped = false;

    for ($i = $openPos; $i < $endLimit; $i++) {
        $ch = $code[$i];
        if ($inStr !== '') {
            if ($escaped) {
                $escaped = false;
            } elseif ($ch === '\\') {
                $escaped = true;
            } elseif ($ch === $inStr) {
                $inStr = '';
            }
            continue;
        }
        if ($ch === '\'' || $ch === '"') {
            $inStr = $ch;
        } elseif ($ch === '(') {
            $depth++;
        } elseif ($ch === ')') {
            $depth--;
            if ($depth === 0) {
                return substr($code, $openPos + 1, $i - $openPos - 1);
            }
        }
    }
    return substr($code, $openPos + 1, min(180, $endLimit - $openPos - 1));
}

/**
 * Split a PHP call argument list on top-level commas only.
 */
function fs_split_call_args($argsStr) {
    $args = array();
    $cur = '';
    $len = strlen($argsStr);
    $p = 0; $b = 0; $c = 0;
    $inStr = '';
    $escaped = false;

    for ($i = 0; $i < $len; $i++) {
        $ch = $argsStr[$i];
        if ($inStr !== '') {
            $cur .= $ch;
            if ($escaped) $escaped = false;
            elseif ($ch === '\\') $escaped = true;
            elseif ($ch === $inStr) $inStr = '';
            continue;
        }
        if ($ch === '\'' || $ch === '"') {
            $inStr = $ch;
            $cur .= $ch;
        } elseif ($ch === '(') { $p++; $cur .= $ch; }
        elseif ($ch === ')') { $p = max(0, $p - 1); $cur .= $ch; }
        elseif ($ch === '[') { $b++; $cur .= $ch; }
        elseif ($ch === ']') { $b = max(0, $b - 1); $cur .= $ch; }
        elseif ($ch === '{') { $c++; $cur .= $ch; }
        elseif ($ch === '}') { $c = max(0, $c - 1); $cur .= $ch; }
        elseif ($ch === ',' && $p === 0 && $b === 0 && $c === 0) {
            $args[] = trim(preg_replace('/\s+/', ' ', $cur));
            $cur = '';
        } else {
            $cur .= $ch;
        }
    }
    if (trim($cur) !== '') {
        $args[] = trim(preg_replace('/\s+/', ' ', $cur));
    }
    return $args;
}

/**
 * Extract a scalar literal or concise constant expression from PHP tokens.
 */
function fs_scalar_literal($t, $idx, $n, $skip, $endChars) {
    if ($idx < 0 || $idx >= $n) return '';
    $parts = array();
    $p = 0; $b = 0;
    for ($k = $idx; $k < $n; $k++) {
        $tk = $t[$k];
        if (!is_array($tk)) {
            if ($p === 0 && $b === 0 && in_array($tk, $endChars, true)) break;
            if ($tk === '(') $p++;
            elseif ($tk === ')') $p = max(0, $p - 1);
            elseif ($tk === '[') $b++;
            elseif ($tk === ']') $b = max(0, $b - 1);
            elseif ($tk === '{') return '';
            $parts[] = $tk;
        } else {
            if ($tk[0] === T_COMMENT || $tk[0] === T_DOC_COMMENT) continue;
            if ($tk[0] === T_FUNCTION) return '';
            if ($tk[0] === T_WHITESPACE) {
                $parts[] = ' ';
                continue;
            }
            $parts[] = $tk[1];
        }
        if (count($parts) > 36) return '';
    }
    $expr = trim(preg_replace('/\s+/', ' ', implode('', $parts)));
    $expr = preg_replace('/\s*([,\(\)\[\]])\s*/', '$1', $expr);
    $expr = str_replace(',', ', ', $expr);
    if ($expr === '' || strpos($expr, "\n") !== false || strlen($expr) > 96) return '';
    return $expr;
}

/**
 * Verify that a matched function call at $offset is standalone (not ->method, ?->method, ::method, or function def).
 */
function fs_is_standalone_call($code, $offset) {
    $i = $offset - 1;
    while ($i >= 0 && ($code[$i] === ' ' || $code[$i] === "\t" || $code[$i] === "\r" || $code[$i] === "\n")) {
        $i--;
    }
    if ($i < 0) return true;
    $ch = $code[$i];
    if ($ch === '>' || $ch === ':') return false;
    // Check preceding keyword (function / new)
    $start = $i;
    while ($start >= 0 && preg_match('/[A-Za-z0-9_]/', $code[$start])) {
        $start--;
    }
    $word = strtolower(substr($code, $start + 1, $i - $start));
    if ($word === 'function' || $word === 'new') return false;
    return true;
}

/**
 * Find enclosing class name (FQN or short) for a given line number.
 */
function fs_class_at_line($classRanges, $line) {
    foreach ($classRanges as $cr) {
        if ($line >= $cr['start'] && $line <= $cr['end']) {
            return $cr['class'];
        }
    }
    return '';
}

/**
 * Resolve a constant or simple string concatenation expression against collected constants.
 * Returns array('text' => string, 'is_literal' => bool, 'resolved_from' => string)
 */
function fs_resolve_const_expr($expr, $constMap, $currentClass = '') {
    $expr = trim((string)$expr);
    if ($expr === '') return array('text' => '', 'is_literal' => false, 'resolved_from' => '');

    // Single quoted/double quoted string literal
    if (preg_match('/^([\'"])([^\'"]*)\1$/', $expr, $m)) {
        return array('text' => $m[2], 'is_literal' => true, 'resolved_from' => '');
    }

    // Simple concatenation: e.g. self::PREFIX . 'hook' or MY_CONST . '_done'
    if (strpos($expr, '.') !== false && strpos($expr, '(') === false) {
        $parts = explode('.', $expr);
        $acc = '';
        $allOk = true;
        foreach ($parts as $pt) {
            $sub = fs_resolve_const_expr(trim($pt), $constMap, $currentClass);
            if (!$sub['is_literal']) { $allOk = false; break; }
            $acc .= $sub['text'];
        }
        if ($allOk) {
            return array('text' => $acc, 'is_literal' => true, 'resolved_from' => $expr);
        }
    }

    // self::CONST or static::CONST
    if (preg_match('/^(?:self|static)::([A-Za-z_][A-Za-z0-9_]*)$/', $expr, $m)) {
        if ($currentClass !== '' && isset($constMap[$currentClass . '::' . $m[1]])) {
            $v = trim($constMap[$currentClass . '::' . $m[1]], "'\"");
            return array('text' => $v, 'is_literal' => true, 'resolved_from' => $expr);
        }
    }

    // ClassName::CONST
    if (preg_match('/^([\\\\A-Za-z_][\\\\A-Za-z0-9_]*)::([A-Za-z_][A-Za-z0-9_]*)$/', $expr, $m)) {
        $cKey = ltrim($m[1], '\\') . '::' . $m[2];
        if (isset($constMap[$cKey])) {
            $v = trim($constMap[$cKey], "'\"");
            return array('text' => $v, 'is_literal' => true, 'resolved_from' => $expr);
        }
    }

    // Global/top-level constant
    if (preg_match('/^[A-Za-z_][A-Za-z0-9_]*$/', $expr) && isset($constMap[$expr])) {
        $v = trim($constMap[$expr], "'\"");
        return array('text' => $v, 'is_literal' => true, 'resolved_from' => $expr);
    }

    return array('text' => $expr, 'is_literal' => false, 'resolved_from' => '');
}

/**
 * Format a resolved hook/identifier name neatly without falsely quoting unresolved expressions.
 */
function fs_fmt_hook_arg($expr, $constMap, $currentClass = '') {
    $res = fs_resolve_const_expr($expr, $constMap, $currentClass);
    if ($res['is_literal']) {
        return "'" . $res['text'] . "'";
    }
    return $res['text'];
}

/**
 * Produce a compact summary of calls/actions inside an inline closure callback.
 */
function fs_summarize_closure($cbRaw, $ln) {
    $noStr = preg_replace('/\'(?:\\\\.|[^\'\\\\])*\'|"(?:\\\\.|[^"\\\\])*"/', "''", $cbRaw);
    $calls = array();
    $skipFn = array(
        'if' => 1, 'for' => 1, 'foreach' => 1, 'while' => 1, 'switch' => 1, 'catch' => 1,
        'return' => 1, 'array' => 1, 'isset' => 1, 'empty' => 1, 'unset' => 1, 'list' => 1,
        'function' => 1, 'fn' => 1, 'use' => 1, 'match' => 1, 'echo' => 1, 'print' => 1,
    );
    if (preg_match_all('/(?:([\\\\A-Za-z0-9_]+::|\$[A-Za-z0-9_]+->))?([A-Za-z_][A-Za-z0-9_]*)\s*\(/', $noStr, $m, PREG_SET_ORDER)) {
        foreach ($m as $hit) {
            $name = $hit[2];
            if (isset($skipFn[strtolower($name)])) continue;
            $label = (!empty($hit[1]) ? $hit[1] : '') . $name . '()';
            if (!in_array($label, $calls, true)) {
                $calls[] = $label;
                if (count($calls) >= 5) break;
            }
        }
    }
    if (!$calls) {
        if (preg_match('/return\s+([^;]{1,50})/', $cbRaw, $rm)) {
            return '{closure@L' . $ln . ': return ' . trim(preg_replace('/\s+/', ' ', $rm[1])) . '}';
        }
        return '{closure@L' . $ln . '}';
    }
    return '{closure@L' . $ln . ': ' . implode(', ', $calls) . '}';
}

/**
 * Parse top-level key => value (or indexed) entries of a PHP array literal ([...] or array(...)).
 */
function fs_extract_php_array_entries($expr) {
    $expr = trim((string)$expr);
    if (strlen($expr) < 2) return array();
    if ($expr[0] === '[' && substr($expr, -1) === ']') {
        $inner = substr($expr, 1, -1);
    } elseif (preg_match('/^array\s*\(([\s\S]*)\)$/i', $expr, $m)) {
        $inner = $m[1];
    } else {
        return array();
    }

    $items = fs_split_call_args($inner);
    $out = array();
    foreach ($items as $item) {
        // Find top-level =>
        $len = strlen($item);
        $p = 0; $b = 0; $c = 0; $inStr = ''; $esc = false; $arrowPos = -1;
        for ($i = 0; $i < $len - 1; $i++) {
            $ch = $item[$i];
            if ($inStr !== '') {
                if ($esc) $esc = false;
                elseif ($ch === '\\') $esc = true;
                elseif ($ch === $inStr) $inStr = '';
                continue;
            }
            if ($ch === '\'' || $ch === '"') $inStr = $ch;
            elseif ($ch === '(') $p++;
            elseif ($ch === ')') $p = max(0, $p - 1);
            elseif ($ch === '[') $b++;
            elseif ($ch === ']') $b = max(0, $b - 1);
            elseif ($ch === '{') $c++;
            elseif ($ch === '}') $c = max(0, $c - 1);
            elseif ($p === 0 && $b === 0 && $c === 0 && $ch === '=' && $item[$i + 1] === '>') {
                $arrowPos = $i;
                break;
            }
        }
        if ($arrowPos >= 0) {
            $k = trim(substr($item, 0, $arrowPos), " \t\r\n'\"");
            $v = trim(substr($item, $arrowPos + 2));
            $out[$k] = $v;
        } else {
            $out[] = trim($item);
        }
    }
    return $out;
}

/**
 * Normalize REST HTTP methods expression (supports WP_REST_Server constants).
 */
function fs_norm_rest_methods($raw) {
    $map = array(
        'WP_REST_Server::READABLE'   => 'GET',
        'WP_REST_Server::CREATABLE'  => 'POST',
        'WP_REST_Server::EDITABLE'   => 'POST/PUT/PATCH',
        'WP_REST_Server::DELETABLE'  => 'DELETE',
        'WP_REST_Server::ALLMETHODS' => 'ALL',
    );
    $s = trim((string)$raw);
    foreach ($map as $k => $v) {
        $s = str_replace(array('\\' . $k, $k), $v, $s);
    }
    $s = trim($s, "'\"");
    $s = preg_replace('/\s+/', ' ', $s);
    return $s !== '' ? $s : 'GET';
}

/**
 * Parse a register_rest_route() call into detailed contract string(s).
 */
function fs_parse_rest_route($args, $ln, $constMap, $currentClass) {
    $out = array();
    if (count($args) < 2) return $out;
    $nsRes = fs_resolve_const_expr($args[0], $constMap, $currentClass);
    $rtRes = fs_resolve_const_expr($args[1], $constMap, $currentClass);
    $routePath = rtrim($nsRes['text'], '/') . '/' . ltrim($rtRes['text'], '/');

    if (!isset($args[2])) {
        $out[] = 'REST ' . $routePath . ' @L' . $ln;
        return $out;
    }

    $entries = fs_extract_php_array_entries($args[2]);
    if (!$entries) {
        $out[] = 'REST ' . $routePath . ' -> ' . substr($args[2], 0, 80) . ' @L' . $ln;
        return $out;
    }

    // Detect single endpoint array vs list of endpoint arrays
    $specs = array();
    if (isset($entries['methods']) || isset($entries['callback']) || isset($entries['permission_callback'])) {
        $specs[] = $entries;
    } else {
        foreach ($entries as $ek => $ev) {
            if (is_int($ek)) {
                $sub = fs_extract_php_array_entries($ev);
                if ($sub) $specs[] = $sub;
            }
        }
    }
    if (!$specs) $specs[] = $entries;

    foreach ($specs as $sp) {
        $meth = isset($sp['methods']) ? fs_norm_rest_methods($sp['methods']) : 'GET';
        $cbRaw = isset($sp['callback']) ? $sp['callback'] : '?';
        $cb = preg_match('/^(static\s+)?(function|fn)\b/i', $cbRaw)
            ? fs_summarize_closure($cbRaw, $ln)
            : substr($cbRaw, 0, 70);

        if (isset($sp['permission_callback'])) {
            $pmRaw = $sp['permission_callback'];
            $perm = preg_match('/^(static\s+)?(function|fn)\b/i', $pmRaw)
                ? fs_summarize_closure($pmRaw, $ln)
                : trim($pmRaw, "'\"");
            if (strlen($perm) > 70) $perm = substr($perm, 0, 67) . '...';
        } else {
            $perm = 'MISSING';
        }

        $argSummary = array();
        if (!empty($sp['args'])) {
            $argDefs = fs_extract_php_array_entries($sp['args']);
            foreach ($argDefs as $ak => $av) {
                if (is_int($ak)) continue;
                $aSpec = fs_extract_php_array_entries($av);
                $flags = array();
                if (!empty($aSpec['type'])) $flags[] = trim($aSpec['type'], "'\"");
                if (isset($aSpec['required']) && strtolower(trim($aSpec['required'])) === 'true') $flags[] = 'req';
                if (!empty($aSpec['sanitize_callback'])) $flags[] = 'san:' . trim($aSpec['sanitize_callback'], "'\"");
                if (!empty($aSpec['validate_callback'])) $flags[] = 'val:' . trim($aSpec['validate_callback'], "'\"");
                $argSummary[] = $ak . ($flags ? ('(' . implode(',', $flags) . ')') : '');
                if (count($argSummary) >= 12) { $argSummary[] = '...'; break; }
            }
        }

        $line = 'REST [' . $meth . '] /' . ltrim($routePath, '/')
              . ' -> cb:' . $cb
              . ' | perm:' . $perm
              . ($argSummary ? (' | args:[' . implode(', ', $argSummary) . ']') : '')
              . ' @L' . $ln;
        $out[] = $line;
    }

    return $out;
}

/**
 * Shared CREATE TABLE parser for both .sql files and PHP dbDelta / inline SQL strings.
 */
function fs_extract_sql_tables($code) {
    $tables = array();
    if (stripos($code, 'CREATE') === false) return $tables;

    if (preg_match_all('/CREATE\s+TABLE(?:\s+IF\s+NOT\s+EXISTS)?\s+[`"\[]?([A-Za-z0-9_.\-\$\{\}]+)[`"\]]?\s*\(/i', $code, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $body = fs_extract_call_args($code, $openPos, 8000);
            if ($body === '') continue;
            $cols = array();
            $idxs = array();
            foreach (preg_split('/\r?\n/', $body) as $cl) {
                $cl = trim($cl, " \t,");
                if ($cl === '' || preg_match('/^(--|\/\*)/', $cl)) continue;
                if (preg_match('/^(PRIMARY\s+KEY|UNIQUE\s+(?:KEY|INDEX)?|KEY|INDEX|FULLTEXT)\s*([^\r\n,]{1,60})/i', $cl, $im)) {
                    $idxs[] = strtoupper(preg_replace('/\s+/', ' ', $im[1])) . ' ' . trim($im[2], " ,");
                    continue;
                }
                if (preg_match('/^(CONSTRAINT|FOREIGN)/i', $cl)) continue;
                if (preg_match('/^[`"\[]?([A-Za-z0-9_]+)[`"\]]?\s+([A-Za-z0-9_()]+)/', $cl, $cm)) {
                    $cols[] = $cm[1] . ':' . strtolower($cm[2]);
                }
            }
            $desc = $h[1][0];
            if ($cols) {
                $desc .= ' (' . implode(', ', array_slice($cols, 0, 20)) . (count($cols) > 20 ? ', ...' : '') . ')';
            }
            if ($idxs) {
                $desc .= ' [idx: ' . implode('; ', array_slice($idxs, 0, 8)) . ']';
            }
            $tables[] = $desc;
        }
    }
    return array_values(array_unique($tables));
}

/**
 * Build a 1-line dataflow summary for a PHP method/function body (used in deep mode).
 */
function fs_analyze_method_flow($body) {
    $in = array();
    $err = array();
    $ret = array();
    $fx = array();

    // Inputs: REST params, superglobals, options
    // OpenCart Inputs: $this->request->post/get, $this->config->get
    if (preg_match_all('/\$this->request->(post|get)\s*\[\s*([\'"])([^\'"]+)\2\s*\]/', $body, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $in[] = $h[1] . ':' . $h[3];
    }
    if (preg_match_all('/\$this->config->get\s*\(\s*([\'"])([^\'"]+)\1\s*\)/', $body, $m)) {
        foreach (array_unique($m[2]) as $k) $in[] = 'cfg:' . $k;
    }
    if (preg_match_all('/->get_param\s*\(\s*([\'"])([^\'"]+)\1/', $body, $m)) {
        foreach (array_unique($m[2]) as $k) $in[] = 'param:' . $k;
    }
    if (preg_match('/->get_json_params\s*\(/', $body)) $in[] = 'json_body';
    if (preg_match('/->get_body\s*\(/', $body)) $in[] = 'raw_body';
    if (preg_match_all('/\$_(GET|POST|REQUEST|FILES)\s*\[\s*([\'"])([^\'"]+)\2\s*\]/', $body, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $in[] = '$' . $h[1] . '[' . $h[3] . ']';
    }
    if (preg_match_all('/\b(?:[a-zA-Z0-9_]*get_option|get_option)\s*\(\s*([\'"])([^\'"]+)\1/', $body, $m)) {
        foreach (array_unique($m[2]) as $k) $in[] = 'opt:' . $k;
    }

    // WP_Error returns
    if (preg_match_all('/new\s+\\\\?WP_Error\s*\(\s*([\'"])([^\'"]+)\1([^;\)]{0,180})/', $body, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) {
            $st = preg_match('/[\'"]status[\'"]\s*=>\s*(\d{3})/', $h[3], $sm) ? (':' . $sm[1]) : '';
            $err[] = $h[2] . $st;
        }
    }

    // Returned array / JSON response keys
    if (preg_match_all('/(?:return\s+(?:new\s+\\\\?WP_REST_Response\s*\(\s*)?|wp_send_json_(?:success|error)\s*\(\s*)(?:\[|array\s*\()([\s\S]{1,350}?)(?:\]|\))/', $body, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) {
            if (preg_match_all('/([\'"])([A-Za-z0-9_]+)\1\s*=>/', $h[1], $km)) {
                foreach ($km[2] as $rk) $ret[] = $rk;
            }
        }
    }

    // Side effects
    if (preg_match_all('/\b(update_post_meta|add_post_meta|delete_post_meta|update_user_meta|update_option|delete_option|wp_mail|do_action|set_transient|as_enqueue_async_action|as_schedule_single_action|wp_remote_get|wp_remote_post|wp_remote_request)\s*\(/', $body, $m)) {
        foreach (array_unique($m[1]) as $s) $fx[] = $s;
    }
    if (preg_match_all('/->(update_meta_data|add_meta_data|delete_meta_data|update_status|save|payment_complete|add_order_note|insert|update|delete|query)\s*\(/', $body, $m)) {
        foreach (array_unique($m[1]) as $s) $fx[] = '->' . $s;
    }

    // OpenCart Outputs & Side effects: redirects, JSON output, views, model writes, auth
    if (preg_match_all('/\$this->response->redirect\s*\(\s*\$this->url->link\s*\(\s*([\'"])([^\'"]+)\1/', $body, $m)) {
        foreach (array_unique($m[2]) as $rd) $fx[] = 'redir:' . $rd;
    }
    if (stripos($body, 'application/json') !== false || preg_match('/->setOutput\s*\(\s*json_encode\b/', $body)) {
        $ret[] = 'JSON';
    }
    if (preg_match_all('/\$this->load->view\s*\(\s*([\'"])([^\'"]+)\1/', $body, $m)) {
        foreach (array_unique($m[2]) as $vw) $ret[] = 'view:' . $vw;
    }
    if (preg_match_all('/\$this->(model_[a-z0-9_]+)->([a-zA-Z0-9_]+)\s*\(/', $body, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $fx[] = $h[1] . '->' . $h[2];
    }
    if (preg_match_all('/\$this->(customer|cart)->(login|logout|add|remove|clear)\s*\(/', $body, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $fx[] = $h[1] . '->' . $h[2];
    }

    $in  = array_slice(array_values(array_unique($in)), 0, 8);
    $err = array_slice(array_values(array_unique($err)), 0, 6);
    $ret = array_slice(array_values(array_unique($ret)), 0, 8);
    $fx  = array_slice(array_values(array_unique($fx)), 0, 8);

    $parts = array();
    if ($in)  $parts[] = 'in[' . implode(',', $in) . ']';
    if ($err) $parts[] = 'err[' . implode(',', $err) . ']';
    if ($ret) $parts[] = 'ret{' . implode(',', $ret) . '}';
    if ($fx)  $parts[] = 'fx[' . implode(',', $fx) . ']';

    return $parts ? ('flow: ' . implode(' | ', $parts)) : '';
}

/**
 * Generic CMS / framework adapter extraction: security/crypto signals, outbound HTTP,
 * queues/locks/state transitions, early exits, and generic register_/add_ hooks.
 */
function fs_analyze_php_generic($cleanCode, &$r, $constMap, $classRanges, $detail = 'standard') {
    // 1. Security, Crypto, Sanitization & Risky calls
    $secCrypto = array();
    $secSan    = array();
    $secRisk   = array();

    $cryptoList = array('hash_equals', 'hash_hmac', 'random_int', 'random_bytes', 'wp_hash', 'wp_hash_password', 'password_hash', 'password_verify', 'openssl_encrypt', 'openssl_decrypt', 'sodium_crypto_box');
    foreach ($cryptoList as $fn) {
        if (preg_match('/\b' . $fn . '\s*\(/', $cleanCode)) $secCrypto[] = $fn;
    }
    if (preg_match_all('/\b(esc_[a-z0-9_]+|sanitize_[a-z0-9_]+|absint|wp_kses[a-z0-9_]*)\s*\(/', $cleanCode, $m)) {
        $secSan = array_slice(array_values(array_unique($m[1])), 0, 12);
    }
    if (strpos($cleanCode, '$wpdb->prepare') !== false) {
        $secSan[] = '$wpdb->prepare';
    }
    foreach (array('unserialize', 'maybe_unserialize', 'eval', 'base64_decode', 'exec', 'shell_exec', 'system', 'passthru', 'proc_open', 'extract') as $rk) {
        if (preg_match('/\b' . $rk . '\s*\(/', $cleanCode, $mm, PREG_OFFSET_CAPTURE)) {
            if (fs_is_standalone_call($cleanCode, $mm[0][1])) $secRisk[] = $rk;
        }
    }
    if ($secCrypto) $r['sec_signals'][] = 'crypto: ' . implode(', ', $secCrypto);
    if ($secSan)    $r['sec_signals'][] = 'sanitize: ' . implode(', ', $secSan);
    if ($secRisk)   $r['sec_signals'][] = 'risky: ' . implode(', ', $secRisk);

    // 2. Outbound HTTP / External Network Calls
    if (preg_match_all('/\b(wp_remote_get|wp_remote_post|wp_remote_request|wp_remote_head|wp_safe_remote_get|wp_safe_remote_post|wp_safe_remote_request)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $rawArgs = fs_extract_call_args($cleanCode, $openPos);
            $args = fs_split_call_args($rawArgs);
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $target = isset($args[0]) ? fs_fmt_hook_arg($args[0], $constMap, $curCls) : '?';
            $flags = array();
            if (isset($args[1])) {
                if (preg_match('/[\'"]timeout[\'"]\s*=>\s*([0-9.]+)/', $args[1], $tm)) $flags[] = 'timeout=' . $tm[1];
                if (preg_match('/[\'"]sslverify[\'"]\s*=>\s*false\b/i', $args[1])) $flags[] = 'SSLVERIFY=FALSE!';
            }
            $r['outbound'][] = $h[1][0] . '(' . substr($target, 0, 80) . ')' . ($flags ? (' [' . implode(', ', $flags) . ']') : '') . ' @L' . $ln;
        }
    }
    if (preg_match_all('/\b(curl_init|curl_exec)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $target = isset($args[0]) ? fs_fmt_hook_arg($args[0], $constMap, $curCls) : '';
            $sslWarn = (preg_match('/CURLOPT_SSL_VERIFYPEER\s*,\s*(?:false|0)\b/i', $cleanCode)) ? ' [SSLVERIFY=FALSE!]' : '';
            $r['outbound'][] = $h[1][0] . '(' . substr($target, 0, 80) . ')' . $sslWarn . ' @L' . $ln;
        }
    }
    if (preg_match_all('/\bfile_get_contents\s*\(\s*([\'"]https?:\/\/[^\'"]+[\'"])/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $r['outbound'][] = 'file_get_contents(' . substr($h[1][0], 0, 80) . ') @L' . $ln;
        }
    }

    // 3. Queues (Action Scheduler), Object Cache & State Transitions
    if (preg_match_all('/\b(as_enqueue_async_action|as_schedule_single_action|as_schedule_recurring_action|as_unschedule_all_actions)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $fnName = $h[1][0];
            // Hook arg index differs by AS function
            $hookIdx = ($fnName === 'as_enqueue_async_action' || $fnName === 'as_unschedule_all_actions') ? 0 : (($fnName === 'as_schedule_single_action') ? 1 : 2);
            $hook = isset($args[$hookIdx]) ? fs_fmt_hook_arg($args[$hookIdx], $constMap, $curCls) : '?';
            $r['queues'][] = $fnName . '(' . $hook . ') @L' . $ln;
        }
    }
    if (preg_match_all('/\b(wp_cache_get|wp_cache_set|wp_cache_add|wp_cache_delete)\s*\(\s*([^,\)]+)/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        $cacheKeys = array();
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $cacheKeys[] = fs_fmt_hook_arg(trim($h[2][0]), $constMap, $curCls);
        }
        if ($cacheKeys) {
            $r['queues'][] = 'wp_cache: ' . implode(', ', array_slice(array_values(array_unique($cacheKeys)), 0, 12));
        }
    }
    if (preg_match_all('/->update_status\s*\(\s*([^,\)]+)/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        $statuses = array();
        foreach ($m as $h) {
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $statuses[] = fs_fmt_hook_arg(trim($h[1][0]), $constMap, $curCls);
        }
        if ($statuses) {
            $r['queues'][] = 'update_status: ' . implode(', ', array_values(array_unique($statuses)));
        }
    }

    // 4. Bootstrap early-exit guards (e.g. if (!class_exists('WooCommerce')) return;)
    if (preg_match_all('/\bif\s*\(\s*(!?\s*(?:class_exists|function_exists|defined|version_compare)\s*\([^)]{1,120}\))\s*\)\s*(?:\{\s*)?(?:return|exit|die)\b/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $cond = trim(preg_replace('/\s+/', ' ', $h[1][0]));
            $r['guards'][] = 'guard(' . $cond . ') @L' . $ln;
        }
    }

    // 5. Generic CMS/Framework fallback for unknown register_* / add_* with string arg
    $knownWp = array(
        'add_action' => 1, 'add_filter' => 1, 'add_shortcode' => 1, 'add_menu_page' => 1, 'add_submenu_page' => 1,
        'add_meta_box' => 1, 'add_settings_field' => 1, 'add_option' => 1, 'add_site_option' => 1, 'add_post_meta' => 1,
        'add_user_meta' => 1, 'add_term_meta' => 1, 'add_query_arg' => 1, 'add_theme_support' => 1, 'add_image_size' => 1,
        'add_editor_style' => 1, 'add_post_type_support' => 1, 'register_post_type' => 1, 'register_taxonomy' => 1,
        'register_rest_route' => 1, 'register_block_type' => 1, 'register_setting' => 1,
        'register_activation_hook' => 1, 'register_deactivation_hook' => 1, 'register_uninstall_hook' => 1,
    );
    if (empty($r['hooks']) && empty($r['wp']) && empty($r['oc_events'])) {
        if (preg_match_all('/\b((?:register|add)_[a-z0-9_]+)\s*\(\s*([\'"])([^\'"]{2,60})\2/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                if (isset($knownWp[$h[1][0]])) continue;
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $r['wp'][] = $h[1][0] . '(' . $h[3][0] . ') @L' . $ln;
            }
        }
    }

    $r['sec_signals'] = array_values(array_unique($r['sec_signals']));
    $r['outbound']    = array_values(array_unique($r['outbound']));
    $r['queues']      = array_values(array_unique($r['queues']));
    $r['guards']      = array_values(array_unique($r['guards']));
}

/**
 * Read lightweight Git context (current branch and modified files) for a project root.
 */
function fs_git_status($root) {
    $gitPath = $root . DIRECTORY_SEPARATOR . '.git';
    if (!is_dir($gitPath) && !is_file($gitPath)) return null;

    $branch = '';
    $headFile = is_dir($gitPath) ? ($gitPath . DIRECTORY_SEPARATOR . 'HEAD') : '';
    if ($headFile !== '' && is_file($headFile)) {
        $head = trim((string)@file_get_contents($headFile));
        if (strpos($head, 'ref: refs/heads/') === 0) {
            $branch = substr($head, 16);
        } elseif ($head !== '') {
            $branch = substr($head, 0, 8) . ' (detached)';
        }
    }

    $dirty = array();
    $dirtyTotal = 0;
    $disabled = (string)ini_get('disable_functions');
    if (function_exists('exec') && stripos($disabled, 'exec') === false) {
        $cmd = 'git -C ' . escapeshellarg($root) . ' status --porcelain --untracked-files=normal 2>&1';
        $lines = array();
        $rc = 0;
        @exec($cmd, $lines, $rc);
        if ($rc === 0 && is_array($lines)) {
            foreach ($lines as $ln) {
                $ln = rtrim($ln, "\r\n");
                if ($ln === '') continue;
                $dirtyTotal++;
                if (count($dirty) < 20) $dirty[] = $ln;
            }
        }
    }

    if ($branch === '' && $dirtyTotal === 0) return null;
    return array('branch' => $branch, 'dirty' => $dirty, 'dirty_total' => $dirtyTotal);
}

function fs_analyze_php($file, $markers, $detail, $isSecret = false) {
    $code = @file_get_contents($file);
    if ($code === false) return null;

    $r = array(
        'lang'         => 'php',
        'lines'        => ($code === '') ? 0 : (substr_count($code, "\n") + 1),
        'namespaces'   => array(),
        'uses'         => array(),
        'includes'     => array(),
        'consts'       => array(),
        'classes'      => array(),
        'functions'    => array(),
        'globals'      => array(),
        'superglobals' => array(),
        'throws'       => array(),
        'catches'      => array(),
        'markers'      => array(),
        'calls'        => array(),
        'defined'      => array(),
        'hooks'        => array(),
        'removals'     => array(),
        'lifecycle'    => array(),
        'security'     => array(),
        'sec_signals'  => array(),
        'outbound'     => array(),
        'queues'       => array(),
        'guards'       => array(),
        'ajax'         => array(),
        'wp'           => array(),
        'rest_routes'  => array(),
        'cron'         => array(),
        'sql_tables'   => array(),
        'wp_data'      => array(),
        'meta_ops'     => array('read' => array(), 'write' => array()),
        'option_defs'  => array(),
        'routes'       => array(),
        'tpl'          => array(),
        'oc_loads'     => array(),
        'oc_events'    => array(),
        'oc_settings'  => array(),
        'oc_tables'    => array(),
        'oc_links'     => array(),
        'oc_inputs'    => array(),
    );

    $t = @token_get_all($code);
    $n = count($t);

    $skip = array(T_WHITESPACE => true, T_COMMENT => true, T_DOC_COMMENT => true);
    $nameIds = array();
    foreach (array('T_STRING', 'T_NS_SEPARATOR', 'T_NAME_QUALIFIED', 'T_NAME_FULLY_QUALIFIED', 'T_NAME_RELATIVE') as $c) {
        if (defined($c)) $nameIds[constant($c)] = true;
    }
    $T_TRAIT   = fs_tk('T_TRAIT');
    $T_IF      = T_INTERFACE;
    $T_ENUM    = fs_tk('T_ENUM');
    $T_CURLY   = fs_tk('T_CURLY_OPEN');
    $T_DOLLAR  = fs_tk('T_DOLLAR_OPEN_CURLY_BRACES');
    $T_NS      = fs_tk('T_NAMESPACE');
    $T_DC      = fs_tk('T_DOUBLE_COLON');
    $T_FN      = fs_tk('T_FN');
    $T_ATTR    = fs_tk('T_ATTRIBUTE');
    $T_RO      = fs_tk('T_READONLY');
    $T_OBJ     = T_OBJECT_OPERATOR;
    $T_NSOBJ   = fs_tk('T_NULLSAFE_OBJECT_OPERATOR');

    $isName = '/^[A-Za-z_\x7f-\xff][A-Za-z0-9_\x7f-\xff]*$/';
    $mods = array(T_PUBLIC => 1, T_PROTECTED => 1, T_PRIVATE => 1, T_STATIC => 1, T_ABSTRACT => 1, T_FINAL => 1);
    if ($T_RO !== -1) $mods[$T_RO] = 1;
    $inc = array(T_REQUIRE => 1, T_REQUIRE_ONCE => 1, T_INCLUDE => 1, T_INCLUDE_ONCE => 1);
    $superList = array('$_GET' => 1, '$_POST' => 1, '$_FILES' => 1, '$_COOKIE' => 1, '$_SESSION' => 1, '$_SERVER' => 1, '$_REQUEST' => 1);

    // Build comment-stripped code for safe regex extraction (preserving line numbers)
    $cleanParts = array();
    for ($ci = 0; $ci < $n; $ci++) {
        $ct = $t[$ci];
        if (is_array($ct) && ($ct[0] === T_COMMENT || $ct[0] === T_DOC_COMMENT)) {
            $nl = substr_count($ct[1], "\n");
            $cleanParts[] = $nl > 0 ? str_repeat("\n", $nl) : ' ';
        } else {
            $cleanParts[] = is_array($ct) ? $ct[1] : $ct;
        }
    }
    $cleanCode = implode('', $cleanParts);
    unset($cleanParts);

    $curNs = '';
    $class = null;
    $classDepth = -1;
    $classKind = '';
    $classStartLine = 0;
    $classRanges = array();
    $constMap = array();
    $methodSpans = array();
    $anonDepths = array();
    $depth = 0;
    $par = 0;
    $curLine = 1;
    $fn = null;
    $fnDepth = -1;
    $fnMeta = null;
    $pendingFn = null;
    $pendingFnMeta = null;
    $pendingAnon = false;
    $doc = '';
    $attrs = array();
    $fnStack = array();
    $superSeen = array();
    $globalSeen = array();

    for ($i = 0; $i < $n; $i++) {
        $x = $t[$i];

        if (!is_array($x)) {
            if ($x === '(') {
                $par++;
            } elseif ($x === ')') {
                $par = max(0, $par - 1);
            } elseif ($x === ';') {
                $pendingFn = null;
                $pendingFnMeta = null;
                $pendingAnon = false;
                $doc = '';
                $attrs = array();
            } elseif ($x === '{') {
                $depth++;
                if ($pendingAnon) {
                    $anonDepths[] = $depth;
                    $pendingAnon = false;
                } elseif ($pendingFn !== null) {
                    $fnStack[] = array($fn, $fnDepth, $fnMeta);
                    $fn = $pendingFn;
                    $fnDepth = $depth;
                    $fnMeta = $pendingFnMeta;
                    $pendingFn = null;
                    $pendingFnMeta = null;
                }
            } elseif ($x === '}') {
                $depth = max(0, $depth - 1);
                if ($anonDepths && $depth < end($anonDepths)) {
                    array_pop($anonDepths);
                }
                if ($fn !== null && $depth < $fnDepth) {
                    if ($fnMeta !== null && $curLine > $fnMeta['start']) {
                        $fromTag = '@L' . $fnMeta['start'];
                        $toTag   = '@L' . $fnMeta['start'] . '-L' . $curLine;
                        if ($fnMeta['class'] !== null) {
                            $r['classes'][$fnMeta['class']]['methods'][$fnMeta['idx']] = str_replace(
                                $fromTag, $toTag, $r['classes'][$fnMeta['class']]['methods'][$fnMeta['idx']]
                            );
                        } else {
                            $r['functions'][$fnMeta['idx']] = str_replace(
                                $fromTag, $toTag, $r['functions'][$fnMeta['idx']]
                            );
                        }
                        if ($detail === 'deep' && empty($fnMeta['is_private'])) {
                            $methodSpans[] = array(
                                'class' => $fnMeta['class'],
                                'idx'   => $fnMeta['idx'],
                                'start' => $fnMeta['start'],
                                'end'   => $curLine,
                            );
                        }
                    }
                    $pv = $fnStack ? array_pop($fnStack) : array(null, -1, null);
                    $fn = $pv[0];
                    $fnDepth = $pv[1];
                    $fnMeta = $pv[2];
                }
                if ($class !== null && $depth < $classDepth) {
                    $classRanges[] = array(
                        'class' => $class,
                        'short' => $r['classes'][$class]['short'],
                        'start' => $classStartLine,
                        'end'   => $curLine,
                    );
                    $class = null;
                    $classDepth = -1;
                    $classKind = '';
                    $classStartLine = 0;
                }
            }
            continue;
        }

        $id = $x[0];
        $curLine = $x[2] + substr_count($x[1], "\n");

        if ($id === T_WHITESPACE) continue;
        if ($id === $T_CURLY || $id === $T_DOLLAR) { $depth++; continue; }

        // Comments & Markers
        if ($id === T_DOC_COMMENT || $id === T_COMMENT) {
            if ($id === T_DOC_COMMENT) $doc = $x[1];
            if (preg_match('/\b(' . $markers . ')\b/', $x[1])) {
                foreach (preg_split('/\r?\n/', $x[1]) as $off => $cl) {
                    if (preg_match('/\b(' . $markers . ')\b[\s:\-]*(.*)$/', $cl, $mm)) {
                        $r['markers'][] = $mm[1] . ' (L' . ($x[2] + $off) . '): ' . trim(preg_replace('/\*\/\s*$/', '', $mm[2]));
                    }
                }
            }
            continue;
        }

        // PHP 8 Attributes #[...]
        if ($T_ATTR !== -1 && $id === $T_ATTR) {
            $bd = 1;
            $as = '#[';
            for ($k = $i + 1; $k < $n && $bd > 0; $k++) {
                $s = fs_txt($t[$k]);
                if ($s === '[') $bd++;
                elseif ($s === ']') $bd--;
                $as .= $s;
            }
            $attrs[] = trim(preg_replace('/\s+/', ' ', $as));
            $i = $k - 1;
            continue;
        }

        $inAnon = !empty($anonDepths);
        $j  = fs_next($t, $i, $skip);
        $nx = ($j >= 0) ? $t[$j] : null;

        // Namespace
        if ($id === $T_NS && $T_NS !== -1) {
            if (is_array($nx) && isset($nameIds[$nx[0]])) {
                $ns = '';
                for ($k = $j; $k < $n && is_array($t[$k]) && isset($nameIds[$t[$k][0]]); $k++) $ns .= $t[$k][1];
                $curNs = trim($ns, '\\');
                if ($curNs !== '' && !in_array($curNs, $r['namespaces'], true)) $r['namespaces'][] = $curNs;
            } elseif ($nx === '{') {
                $curNs = '';
            }
            continue;
        }

        // Use statements (file imports & class trait uses) — advance $i past statement to avoid hitting `use const`
        if ($id === T_USE) {
            $isFileUse  = ($class === null && !$inAnon && $depth <= 1 && $nx !== '(' && $par === 0);
            $isTraitUse = ($class !== null && !$inAnon && $depth === $classDepth && $fn === null && $par === 0);
            if ($isFileUse || $isTraitUse) {
                $s = '';
                for ($k = $i + 1; $k < $n; $k++) {
                    $tk = $t[$k];
                    if ($tk === ';') break;
                    if ($tk === '{' && $isTraitUse) break;
                    $s .= fs_txt($tk);
                }
                $uStr = trim(preg_replace('/\s+/', ' ', $s));
                if ($uStr !== '') {
                    if ($isTraitUse) $r['classes'][$class]['traits'][] = $uStr;
                    else $r['uses'][] = $uStr;
                }
                if ($isFileUse) $i = $k;
            }
            continue;
        }

        // Class / Interface / Trait / Enum
        if ($id === T_CLASS || $id === $T_IF || $id === $T_TRAIT || ($T_ENUM !== -1 && $id === $T_ENUM)) {
            $p = fs_prev($t, $i, $skip);
            $pt = ($p >= 0 && is_array($t[$p])) ? $t[$p][0] : 0;
            if ($pt === $T_DC) continue;

            if ($id === T_CLASS && ($pt === T_NEW || !is_array($nx) || $nx[0] !== T_STRING)) {
                $pendingAnon = true;
                $doc = '';
                $attrs = array();
                continue;
            }

            if (is_array($nx) && $nx[0] === T_STRING) {
                $kind = ($id === T_CLASS) ? 'class' : (($id === $T_TRAIT) ? 'trait' : (($id === $T_IF) ? 'interface' : 'enum'));
                $cMod = '';
                for ($k = $i - 1; $k >= 0 && $k >= $i - 8; $k--) {
                    $tt = $t[$k];
                    if (!is_array($tt)) break;
                    if ($tt[0] === T_WHITESPACE) continue;
                    if (isset($mods[$tt[0]])) $cMod = $tt[1] . ' ' . $cMod; else break;
                }
                $ext = '';
                for ($k = $j + 1; $k < $n && $t[$k] !== '{'; $k++) $ext .= fs_txt($t[$k]);
                $shortName = $nx[1];
                $fqn = ($curNs !== '') ? ($curNs . '\\' . $shortName) : $shortName;
                $class = $fqn;
                $classDepth = $depth + 1;
                $classKind = $kind;
                $classStartLine = $x[2];
                $r['classes'][$class] = array(
                    'short'   => $shortName,
                    'kind'    => trim($cMod . $kind),
                    'line'    => $x[2],
                    'doc'     => fs_doc_summary($doc),
                    'attrs'   => $attrs,
                    'ext'     => trim(preg_replace('/\s+/', ' ', $ext)),
                    'traits'  => array(),
                    'cases'   => array(),
                    'consts'  => array(),
                    'props'   => array(),
                    'methods' => array(),
                );
                $doc = '';
                $attrs = array();
            }
            continue;
        }

        // Enum cases (PHP 8.1+)
        if ($id === T_CASE && $class !== null && !$inAnon && $classKind === 'enum' && $depth === $classDepth && $fn === null) {
            if (is_array($nx) && $nx[0] === T_STRING) {
                $cs = $nx[1];
                for ($k = $j + 1; $k < $n && $t[$k] !== ';' && strlen($cs) < 80; $k++) $cs .= fs_txt($t[$k]);
                $r['classes'][$class]['cases'][] = trim(preg_replace('/\s+/', ' ', $cs));
            }
            continue;
        }

        // Constants (PHP 5.6 -> 8.3 typed constants + value capture + constMap for hook resolution)
        if ($id === T_CONST && !$inAnon) {
            $pPrev = fs_prev($t, $i, $skip);
            if ($pPrev >= 0 && is_array($t[$pPrev]) && $t[$pPrev][0] === T_USE) continue;

            // Collect tokens from after `const` up to the first `=` (skipping comments/whitespace)
            $beforeEq = array();
            $eqIdx = -1;
            for ($k = $i + 1; $k < $n; $k++) {
                $tk = $t[$k];
                if ($tk === ';') break;
                if ($tk === '=') { $eqIdx = $k; break; }
                if (is_array($tk) && isset($skip[$tk[0]])) continue;
                $beforeEq[] = $tk;
            }

            if ($eqIdx >= 0 && !empty($beforeEq)) {
                $nameTok = array_pop($beforeEq);
                $cName = fs_txt($nameTok);
                if (preg_match($isName, $cName)) {
                    $typeParts = array();
                    foreach ($beforeEq as $bt) $typeParts[] = fs_txt($bt);
                    $typeStr = implode('', $typeParts);
                    if ($typeStr !== '') $typeStr .= ' ';

                    $valStr = '';
                    $lit = '';
                    if (!$isSecret) {
                        $valIdx = fs_next($t, $eqIdx, $skip);
                        $lit = fs_scalar_literal($t, $valIdx, $n, $skip, array(';', ','));
                        if ($lit !== '') $valStr = ' = ' . $lit;
                    }

                    if ($class !== null && $depth === $classDepth && $fn === null) {
                        $vis = '';
                        for ($k = $i - 1; $k >= 0 && $k >= $i - 8; $k--) {
                            $tt = $t[$k];
                            if (!is_array($tt)) break;
                            if ($tt[0] === T_WHITESPACE) continue;
                            if (isset($mods[$tt[0]])) $vis = $tt[1] . ' ' . $vis; else break;
                        }
                        $r['classes'][$class]['consts'][] = trim($vis . $typeStr . $cName) . $valStr;
                        if ($lit !== '') {
                            $constMap[$class . '::' . $cName] = $lit;
                            $constMap[$r['classes'][$class]['short'] . '::' . $cName] = $lit;
                        }
                        $attrs = array();
                    } elseif ($class === null && $fn === null) {
                        $r['consts'][] = trim($typeStr . $cName) . $valStr . ' (L' . $x[2] . ')';
                        if ($lit !== '') {
                            $constMap[$cName] = $lit;
                        }
                    }
                }
            }
            continue;
        }

        // Global keyword ($wpdb, etc.)
        if ($id === T_GLOBAL) {
            for ($k = $i + 1; $k < $n && $t[$k] !== ';'; $k++) {
                if (is_array($t[$k]) && $t[$k][0] === T_VARIABLE) {
                    $globalSeen[$t[$k][1]] = true;
                }
            }
            continue;
        }

        // Variables: Superglobals & Class Properties
        if ($id === T_VARIABLE) {
            if (isset($superList[$x[1]])) {
                $superSeen[$x[1]] = true;
            }
            if ($class !== null && !$inAnon && $depth === $classDepth && $par === 0 && $fn === null && $pendingFn === null) {
                $parts = array();
                for ($k = $i - 1; $k >= 0 && $k >= $i - 20; $k--) {
                    $tt = $t[$k];
                    if (!is_array($tt)) {
                        if ($tt === '?' || $tt === '|' || $tt === '&') { $parts[] = $tt; continue; }
                        break;
                    }
                    if ($tt[0] === T_WHITESPACE) continue;
                    if (isset($mods[$tt[0]]) || $tt[0] === T_VAR || isset($nameIds[$tt[0]]) || $tt[0] === T_ARRAY || $tt[0] === T_CALLABLE) {
                        $parts[] = $tt[1];
                    } else {
                        break;
                    }
                }
                $prefix = implode(' ', array_reverse($parts));
                $prefix = preg_replace('/\?\s+/', '?', $prefix);
                $prefix = preg_replace('/\s*\|\s*/', '|', $prefix);
                $propStr = trim($prefix . ' ' . $x[1]);
                if ($attrs) $propStr = implode(' ', $attrs) . ' ' . $propStr;
                $r['classes'][$class]['props'][] = $propStr;
                $attrs = array();
            }
            continue;
        }

        // Arrow functions (PHP 7.4+)
        if ($T_FN !== -1 && $id === $T_FN) {
            if ($nx === '&') { $j = fs_next($t, $j, $skip); $nx = ($j >= 0) ? $t[$j] : null; }
            if ($nx === '(') {
                $pd = 0;
                for ($k = $j; $k < $n; $k++) {
                    $s = fs_txt($t[$k]);
                    if ($s === '(') $pd++;
                    elseif ($s === ')') { $pd--; if ($pd === 0) break; }
                }
                $i = $k;
            }
            continue;
        }

        // Functions & Methods
        if ($id === T_FUNCTION) {
            $p = fs_prev($t, $i, $skip);
            if ($p >= 0 && is_array($t[$p]) && $t[$p][0] === T_USE) continue;
            if ($nx === '&') { $j = fs_next($t, $j, $skip); $nx = ($j >= 0) ? $t[$j] : null; }

            if ($nx === '(') {
                $pd = 0;
                for ($k = $j; $k < $n; $k++) {
                    $s = fs_txt($t[$k]);
                    if ($s === '(') $pd++;
                    elseif ($s === ')') $pd--;
                    elseif ($pd === 0 && ($s === '{' || $s === ';')) break;
                }
                if ($k < $n && $t[$k] === '{') {
                    $pendingFn = '{closure@L' . $x[2] . '}';
                    $pendingFnMeta = null;
                }
                $i = $k - 1;
                $doc = '';
                $attrs = array();
                continue;
            }

            if (is_array($nx) && preg_match($isName, $nx[1]) && $nx[0] !== T_VARIABLE) {
                $name = $nx[1];
                $vis = '';
                $isPrivate = false;
                for ($k = $i - 1; $k >= 0 && $k >= $i - 12; $k--) {
                    $tt = $t[$k];
                    if (!is_array($tt)) break;
                    if ($tt[0] === T_WHITESPACE) continue;
                    if (isset($mods[$tt[0]])) {
                        $vis = $tt[1] . ' ' . $vis;
                        if ($tt[0] === T_PRIVATE) $isPrivate = true;
                    } else {
                        break;
                    }
                }

                $sig = '';
                $pd = 0;
                $paramTokens = array();
                for ($k = $j + 1; $k < $n; $k++) {
                    if (is_array($t[$k])) {
                        $curLine = $t[$k][2] + substr_count($t[$k][1], "\n");
                    }
                    $s = fs_txt($t[$k]);
                    if ($s === '(') {
                        $pd++;
                        $sig .= $s;
                        if ($pd > 1) $paramTokens[] = $t[$k];
                        continue;
                    } elseif ($s === ')') {
                        $pd--;
                        $sig .= $s;
                        if ($pd === 0) { $k++; break; }
                        $paramTokens[] = $t[$k];
                        continue;
                    }
                    $sig .= $s;
                    if ($pd >= 1) $paramTokens[] = $t[$k];
                }

                // Promoted properties in __construct (PHP 8.0+ & 8.4 asymmetric visibility)
                if (!$inAnon && $class !== null && strtolower($name) === '__construct' && $paramTokens) {
                    $chunks = array();
                    $curChunk = '';
                    $subP = 0;
                    foreach ($paramTokens as $ptk) {
                        $ps = fs_txt($ptk);
                        if ($ps === '(' || $ps === '[') $subP++;
                        elseif ($ps === ')' || $ps === ']') $subP = max(0, $subP - 1);
                        if ($ps === ',' && $subP === 0) { $chunks[] = trim($curChunk); $curChunk = ''; }
                        else $curChunk .= $ps;
                    }
                    if (trim($curChunk) !== '') $chunks[] = trim($curChunk);
                    foreach ($chunks as $ch) {
                        $ch = trim(preg_replace('/\s+/', ' ', $ch));
                        if (preg_match('/^\s*(?:#\[[^\]]+\]\s*)*(?:readonly\s+)?(public|protected|private)\b/', $ch)) {
                            $chClean = preg_replace('/\s*=.*$/', '', $ch);
                            $r['classes'][$class]['props'][] = $chClean . ' (promoted)';
                        }
                    }
                }

                $ret = '';
                for (; $k < $n && $t[$k] !== '{' && $t[$k] !== ';'; $k++) {
                    if (is_array($t[$k])) {
                        $curLine = $t[$k][2] + substr_count($t[$k][1], "\n");
                    }
                    $ret .= fs_txt($t[$k]);
                }
                $sig = preg_replace('/\s+/', ' ', $sig) . preg_replace('/\s+/', ' ', rtrim($ret));

                if (!$inAnon) {
                    $attrPrefix = $attrs ? (implode(' ', $attrs) . ' ') : '';
                    $entry = $attrPrefix . trim($vis . $name) . $sig . ' @L' . $x[2];
                    if ($detail === 'deep') {
                        $dt = fs_doc_types($doc);
                        if ($dt !== '') $entry .= ' ' . $dt;
                    }
                    $d = fs_doc_summary($doc);
                    if ($d !== '' && $detail !== 'compact') $entry .= ' - ' . $d;

                    $key = ($class !== null) ? ($class . '::' . $name) : (($curNs !== '') ? ($curNs . '\\' . $name) : $name);
                    $storedIdx = null;
                    if ($class !== null) {
                        if (!($detail === 'compact' && $isPrivate)) {
                            $r['classes'][$class]['methods'][] = $entry;
                            $storedIdx = count($r['classes'][$class]['methods']) - 1;
                        }
                    } else {
                        $r['functions'][] = $entry;
                        $storedIdx = count($r['functions']) - 1;
                    }
                    $r['defined'][$key] = array('short' => $name, 'class' => $class);
                    $pendingFn = $key;
                    $pendingFnMeta = ($storedIdx !== null) ? array('class' => $class, 'idx' => $storedIdx, 'start' => $x[2], 'is_private' => $isPrivate) : null;
                } else {
                    $pendingFn = '{anon@L' . $x[2] . '}';
                    $pendingFnMeta = null;
                }
                $doc = '';
                $attrs = array();
                $i = $k - 1;
            }
            continue;
        }

        // Function / Method Calls (receiver-aware) + define()
        if ($id === T_STRING) {
            if ($nx === '(') {
                $p = fs_prev($t, $i, $skip);
                $pt = ($p >= 0 && is_array($t[$p])) ? $t[$p][0] : 0;

                if (strtolower($x[1]) === 'define' && $pt !== $T_OBJ && $pt !== $T_DC) {
                    $kArg = fs_next($t, $j, $skip);
                    if ($kArg >= 0 && is_array($t[$kArg]) && $t[$kArg][0] === T_CONSTANT_ENCAPSED_STRING) {
                        $cname = trim($t[$kArg][1], "'\"");
                        $valStr = '';
                        $lit = '';
                        if (!$isSecret) {
                            $comma = fs_next($t, $kArg, $skip);
                            if ($comma >= 0 && $t[$comma] === ',') {
                                $valIdx = fs_next($t, $comma, $skip);
                                $lit = fs_scalar_literal($t, $valIdx, $n, $skip, array(')', ','));
                                if ($lit !== '') $valStr = ' = ' . $lit;
                            }
                        }
                        if ($cname !== '') {
                            $r['consts'][] = $cname . $valStr . ' (L' . $x[2] . ')';
                            if ($lit !== '') $constMap[$cname] = $lit;
                        }
                    }
                }

                if ($fn !== null && $pt !== T_FUNCTION && $pt !== T_NEW) {
                    $recv = '';
                    if ($pt === $T_OBJ || ($T_NSOBJ !== -1 && $pt === $T_NSOBJ)) {
                        $p2 = fs_prev($t, $p, $skip);
                        if ($p2 >= 0 && is_array($t[$p2]) && $t[$p2][0] === T_VARIABLE) {
                            $recv = ($t[$p2][1] === '$this') ? '$this' : '$var';
                        } elseif ($p2 >= 0 && is_array($t[$p2]) && $t[$p2][0] === T_STRING && strpos($t[$p2][1], 'model_') === 0) {
                            $p3 = fs_prev($t, $p2, $skip);
                            $p4 = ($p3 >= 0) ? fs_prev($t, $p3, $skip) : -1;
                            if ($p3 >= 0 && is_array($t[$p3]) && $t[$p3][0] === $T_OBJ
                                && $p4 >= 0 && is_array($t[$p4]) && $t[$p4][0] === T_VARIABLE && $t[$p4][1] === '$this') {
                                $recv = '$oc_model:' . $t[$p2][1];
                            } else {
                                $recv = '$expr';
                            }
                        } else {
                            $recv = '$expr';
                        }
                    } elseif ($pt === $T_DC) {
                        $p2 = fs_prev($t, $p, $skip);
                        if ($p2 >= 0 && is_array($t[$p2])) {
                            $recv = $t[$p2][1];
                        }
                    }
                    $callKey = $recv . '|' . $x[1];
                    $r['calls'][$fn][$callKey] = array('recv' => $recv, 'name' => $x[1]);
                }
            }
            continue;
        }

        // Throws
        if ($id === T_THROW) {
            if (is_array($nx) && $nx[0] === T_NEW) {
                $k = fs_next($t, $j, $skip);
                $nm = '';
                while ($k >= 0 && $k < $n && is_array($t[$k]) && isset($nameIds[$t[$k][0]])) { $nm .= $t[$k][1]; $k++; }
                if ($nm !== '') $r['throws'][] = ($fn !== null ? $fn : 'global') . ' throws ' . $nm . ' (L' . $x[2] . ')';
            }
            continue;
        }

        // Catches
        if ($id === T_CATCH) {
            $s = '';
            for ($k = $i + 1; $k < $n; $k++) {
                $q = $t[$k];
                if ($q === '(') continue;
                if ($q === ')') break;
                if (is_array($q) && ($q[0] === T_VARIABLE || $q[0] === T_WHITESPACE)) continue;
                $s .= fs_txt($q);
            }
            $r['catches'][] = ($fn !== null ? $fn : 'global') . ' catches ' . trim($s) . ' (L' . $x[2] . ')';
            continue;
        }

        // Includes / Requires
        if (isset($inc[$id])) {
            $s = '';
            for ($k = $i + 1; $k < $n && $t[$k] !== ';' && strlen($s) < 200; $k++) $s .= fs_txt($t[$k]);
            $r['includes'][] = trim(preg_replace('/\s+/', ' ', $s));
            continue;
        }
    }
    unset($t);

    // Attach 1-line dataflow summary to non-private methods/functions in deep mode
    if ($detail === 'deep' && $methodSpans) {
        $cleanLines = explode("\n", $cleanCode);
        foreach ($methodSpans as $sp) {
            $slice = implode("\n", array_slice($cleanLines, max(0, $sp['start'] - 1), ($sp['end'] - $sp['start']) + 1));
            $flow = fs_analyze_method_flow($slice);
            if ($flow !== '') {
                if ($sp['class'] !== null) {
                    $r['classes'][$sp['class']]['methods'][$sp['idx']] .= ' | ' . $flow;
                } else {
                    $r['functions'][$sp['idx']] .= ' | ' . $flow;
                }
            }
        }
        unset($cleanLines);
    }

    $r['globals']      = array_keys($globalSeen);
    $r['superglobals'] = array_keys($superSeen);

    $keyCap = ($detail === 'deep') ? 50 : 20;

    // ---- Balanced & Constant-Aware WordPress / Framework Extraction ----

    // WordPress Hooks: add_action / add_filter (const resolution + closure summary)
    if (strpos($cleanCode, 'add_action') !== false || strpos($cleanCode, 'add_filter') !== false) {
        if (preg_match_all('/\b(add_action|add_filter)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $openPos = $h[0][1] + strlen($h[0][0]) - 1;
                $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
                if (count($args) < 2) continue;
                $hookType = $h[1][0];
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $curCls = fs_class_at_line($classRanges, $ln);
                $hkRes = fs_resolve_const_expr($args[0], $constMap, $curCls);
                $hookFmt = $hkRes['is_literal'] ? ("'" . $hkRes['text'] . "'") : $hkRes['text'];
                $cbRaw = $args[1];
                $cb = preg_match('/^(static\s+)?(function|fn)\b/i', $cbRaw)
                    ? fs_summarize_closure($cbRaw, $ln)
                    : substr($cbRaw, 0, 90);
                $metaExtra = '';
                if (isset($args[2]) && $args[2] !== '10') {
                    $metaExtra = ' [p:' . $args[2] . (isset($args[3]) && $args[3] !== '1' ? (', a:' . $args[3]) : '') . ']';
                } elseif (isset($args[3]) && $args[3] !== '1') {
                    $metaExtra = ' [p:10, a:' . $args[3] . ']';
                }
                if ($hkRes['is_literal'] && strpos($hkRes['text'], 'wp_ajax_') === 0) {
                    $r['ajax'][] = $hkRes['text'] . ' -> ' . $cb . $metaExtra . ' @L' . $ln;
                } else {
                    $r['hooks'][] = $hookType . '(' . $hookFmt . ') -> ' . $cb . $metaExtra . ' @L' . $ln;
                }
            }
        }
    }

    // WordPress Hook Removals (remove_action / remove_filter)
    if (strpos($cleanCode, 'remove_action') !== false || strpos($cleanCode, 'remove_filter') !== false) {
        if (preg_match_all('/\b(remove_action|remove_filter)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $openPos = $h[0][1] + strlen($h[0][0]) - 1;
                $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
                if (count($args) < 2) continue;
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $curCls = fs_class_at_line($classRanges, $ln);
                $r['removals'][] = $h[1][0] . '(' . fs_fmt_hook_arg($args[0], $constMap, $curCls) . ') -> ' . substr($args[1], 0, 80) . ' @L' . $ln;
            }
        }
    }

    // WordPress Plugin Lifecycle Hooks
    if (preg_match_all('/\b(register_activation_hook|register_deactivation_hook|register_uninstall_hook)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
            if (count($args) < 2) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $cb = preg_match('/^(static\s+)?(function|fn)\b/i', $args[1]) ? fs_summarize_closure($args[1], $ln) : substr($args[1], 0, 90);
            $r['lifecycle'][] = $h[1][0] . ' -> ' . $cb . ' @L' . $ln;
        }
    }

    // WordPress Security Surface: Capabilities & Nonces
    if (preg_match_all('/\b(current_user_can|wp_verify_nonce|check_admin_referer|check_ajax_referer)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
            if (!$args) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $target = ($h[1][0] === 'wp_verify_nonce' && isset($args[1])) ? $args[1] : $args[0];
            $r['security'][] = $h[1][0] . '(' . substr(fs_fmt_hook_arg($target, $constMap, $curCls), 0, 60) . ') @L' . $ln;
        }
    }

    // WordPress REST Routes (full contract: methods, callback, permission_callback, args)
    if (strpos($cleanCode, 'register_rest_route') !== false) {
        if (preg_match_all('/\bregister_rest_route\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $openPos = $h[0][1] + strlen($h[0][0]) - 1;
                $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos, 4000));
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $curCls = fs_class_at_line($classRanges, $ln);
                foreach (fs_parse_rest_route($args, $ln, $constMap, $curCls) as $rr) {
                    $r['rest_routes'][] = $rr;
                }
            }
        }
    }

    // WordPress Cron: wp_schedule_event / wp_schedule_single_event / cron_schedules
    if (strpos($cleanCode, 'wp_schedule_') !== false) {
        if (preg_match_all('/\b(wp_schedule_event|wp_schedule_single_event)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $openPos = $h[0][1] + strlen($h[0][0]) - 1;
                $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $curCls = fs_class_at_line($classRanges, $ln);
                if ($h[1][0] === 'wp_schedule_event' && count($args) >= 3) {
                    $rec  = fs_fmt_hook_arg($args[1], $constMap, $curCls);
                    $hook = fs_fmt_hook_arg($args[2], $constMap, $curCls);
                    $r['cron'][] = 'wp_schedule_event(' . $rec . ', ' . $hook . ') @L' . $ln;
                } elseif ($h[1][0] === 'wp_schedule_single_event' && count($args) >= 2) {
                    $hook = fs_fmt_hook_arg($args[1], $constMap, $curCls);
                    $r['cron'][] = 'wp_schedule_single_event(' . $hook . ') @L' . $ln;
                }
            }
        }
    }
    if (strpos($cleanCode, 'interval') !== false && strpos($cleanCode, 'cron_schedules') !== false) {
        if (preg_match_all('/\$\w+\s*\[\s*([\'"])([^\'"]+)\1\s*\]\s*=\s*(?:\[|array\s*\()([\s\S]{1,260}?)(?:\]|\))/', $cleanCode, $m, PREG_SET_ORDER)) {
            foreach ($m as $h) {
                if (preg_match('/[\'"]interval[\'"]\s*=>\s*([^,\)\]]+)/', $h[3], $im)) {
                    $r['cron'][] = "cron_schedule('" . $h[2] . "': interval=" . trim($im[1]) . ')';
                }
            }
        }
    }

    // Other WordPress Registrations: CPT, Taxonomy, Shortcode, Block, Menus, Settings
    if (preg_match_all('/\b(register_post_type|register_taxonomy|add_shortcode|register_block_type|add_menu_page|add_submenu_page|add_meta_box|register_setting|add_settings_field)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
            if (!$args) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $a1 = fs_fmt_hook_arg($args[0], $constMap, $curCls);
            $a2 = (isset($args[1]) && in_array($h[1][0], array('register_taxonomy', 'add_shortcode', 'register_setting'), true))
                ? (', ' . substr(fs_fmt_hook_arg($args[1], $constMap, $curCls), 0, 50)) : '';
            $r['wp'][] = $h[1][0] . '(' . $a1 . $a2 . ') @L' . $ln;
        }
    }

    // Inline PHP SQL CREATE TABLE / dbDelta extraction
    if (stripos($cleanCode, 'CREATE TABLE') !== false) {
        $r['sql_tables'] = fs_extract_sql_tables($cleanCode);
    }

    // WordPress Options (standard + custom *_get_option wrappers with default values)
    $optKeys = array();
    if (preg_match_all('/\b(?:get_option|update_option|add_option|delete_option)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos, 400));
            if (!$args) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $kr = fs_resolve_const_expr($args[0], $constMap, $curCls);
            if ($kr['is_literal'] && $kr['text'] !== '') {
                $optKeys[] = $kr['text'];
                if (strpos($h[0][0], 'get_option') === 0 && isset($args[1]) && !$isSecret && strlen($args[1]) <= 40) {
                    $r['option_defs'][$kr['text']] = $args[1];
                }
            }
        }
    }
    // Custom option getters like tg_core_get_option('key', default) or my_plugin_get_option('key', default)
    if (preg_match_all('/\b([a-zA-Z0-9_]+_get_option)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $openPos = $h[0][1] + strlen($h[0][0]) - 1;
            $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos, 400));
            if (!$args) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $kr = fs_resolve_const_expr($args[0], $constMap, $curCls);
            if ($kr['is_literal'] && $kr['text'] !== '') {
                $def = (isset($args[1]) && !$isSecret && strlen($args[1]) <= 40) ? $args[1] : '(no default)';
                $r['option_defs'][$h[1][0] . ':' . $kr['text']] = $def;
            }
        }
    }
    $optKeys = array_values(array_unique($optKeys));
    if ($optKeys) $r['wp_data'][] = 'options: ' . implode(', ', array_slice($optKeys, 0, $keyCap));

    $siteOptKeys = array();
    if (preg_match_all('/\b(?:get_site_option|update_site_option|add_site_option|delete_site_option|get_network_option|update_network_option)\s*\(\s*(?:[^,]+,\s*)?([\'"])([^\'"]+)\1/', $cleanCode, $m)) {
        $siteOptKeys = array_values(array_unique($m[2]));
    }
    if ($siteOptKeys) $r['wp_data'][] = 'network_options: ' . implode(', ', array_slice($siteOptKeys, 0, $keyCap));

    $userOptKeys = array();
    if (preg_match_all('/\b(?:get_user_option|update_user_option|delete_user_option)\s*\(\s*([\'"])([^\'"]+)\1/', $cleanCode, $m)) {
        $userOptKeys = array_values(array_unique($m[2]));
    }
    if ($userOptKeys) $r['wp_data'][] = 'user_options: ' . implode(', ', array_slice($userOptKeys, 0, $keyCap));

    $transKeys = array();
    if (preg_match_all('/\b(?:get_transient|set_transient|delete_transient|get_site_transient|set_site_transient|delete_site_transient)\s*\(\s*([^,\)]+)/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $tr = fs_resolve_const_expr(trim($h[1][0]), $constMap, $curCls);
            if ($tr['is_literal'] && $tr['text'] !== '') $transKeys[] = $tr['text'];
        }
        $transKeys = array_values(array_unique($transKeys));
    }
    if ($transKeys) $r['wp_data'][] = 'transients: ' . implode(', ', array_slice($transKeys, 0, $keyCap));

    // Meta Keys with Read vs Write tracking (WP post/user/term meta + WooCommerce HPOS order/object meta)
    $metaRead = array();
    $metaWrite = array();
    if (preg_match_all('/\b(get_post_meta|update_post_meta|add_post_meta|delete_post_meta|get_user_meta|update_user_meta|delete_user_meta|get_term_meta|update_term_meta)\s*\([^,]+,\s*([^,\)]+)/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $mr = fs_resolve_const_expr(trim($h[2][0]), $constMap, $curCls);
            if (!$mr['is_literal'] || $mr['text'] === '') continue;
            if (strpos($h[1][0], 'get_') === 0) $metaRead[$mr['text']] = true;
            else $metaWrite[$mr['text']] = true;
        }
    }
    if (preg_match_all('/->(get_meta|update_meta_data|add_meta_data|delete_meta_data)\s*\(\s*([^,\)]+)/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
            $curCls = fs_class_at_line($classRanges, $ln);
            $mr = fs_resolve_const_expr(trim($h[2][0]), $constMap, $curCls);
            if (!$mr['is_literal'] || $mr['text'] === '') continue;
            if ($h[1][0] === 'get_meta') $metaRead[$mr['text']] = true;
            else $metaWrite[$mr['text']] = true;
        }
    }
    $r['meta_ops']['read']  = array_keys($metaRead);
    $r['meta_ops']['write'] = array_keys($metaWrite);
    $allMetaKeys = array_values(array_unique(array_merge($r['meta_ops']['write'], $r['meta_ops']['read'])));
    if ($allMetaKeys) {
        $mParts = array();
        foreach (array_slice($allMetaKeys, 0, $keyCap) as $mk) {
            $rw = (isset($metaWrite[$mk]) ? 'W' : '') . (isset($metaRead[$mk]) ? 'R' : '');
            $mParts[] = $mk . '[' . $rw . ']';
        }
        $r['wp_data'][] = 'meta_keys: ' . implode(', ', $mParts);
    }

    if (strpos($cleanCode, '$wpdb->') !== false) {
        if (preg_match_all('/\$wpdb->(get_results|get_row|get_var|get_col|query|insert|update|delete|prepare)\b/', $cleanCode, $m)) {
            $r['wp_data'][] = '$wpdb: ' . implode(', ', array_values(array_unique($m[1])));
        }
    }

    // Laravel / Generic PHP Routes
    if (strpos($cleanCode, 'Route::') !== false) {
        if (preg_match_all('/\bRoute::(get|post|put|patch|delete|any|match|resource|apiResource)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                $openPos = $h[0][1] + strlen($h[0][0]) - 1;
                $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
                if (count($args) < 2) continue;
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $r['routes'][] = strtoupper($h[1][0]) . ' ' . trim($args[0], "'\"") . ' -> ' . substr($args[1], 0, 90) . ' @L' . $ln;
            }
        }
    }

    // WordPress Templates, Enqueues & Custom Hooks Fired (receiver-checked!)
    if (preg_match('/Template Name:\s*(.+)/', substr($code, 0, 2048), $m)) {
        $r['tpl'][] = 'Template Name: ' . trim($m[1]);
    }
    if (strpos($cleanCode, 'get_') !== false) {
        if (preg_match_all('/\bget_template_part\s*\(\s*([\'"])([^\'"]+)\1(?:\s*,\s*([\'"])([^\'"]*)\3)?/s', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $r['tpl'][] = 'get_template_part(' . $h[2][0] . (isset($h[4][0]) && $h[4][0] !== '' ? ', ' . $h[4][0] : '') . ')';
            }
        }
        if (preg_match_all('/\b(get_header|get_footer|get_sidebar)\s*\(\s*(?:([\'"])([^\'"]*)\2)?/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $r['tpl'][] = $h[1][0] . '(' . (isset($h[3][0]) ? $h[3][0] : '') . ')';
            }
        }
    }
    if (strpos($cleanCode, 'wp_enqueue_') !== false || strpos($cleanCode, 'wp_localize_script') !== false || strpos($cleanCode, 'wp_add_inline_') !== false) {
        if (preg_match_all('/\b(wp_enqueue_style|wp_enqueue_script|wp_localize_script|wp_add_inline_script|wp_add_inline_style)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $openPos = $h[0][1] + strlen($h[0][0]) - 1;
                $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
                if (!$args) continue;
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $fnName = str_replace('wp_', '', $h[1][0]);
                $handle = trim($args[0], "'\"");
                $src = (isset($args[1]) && $args[1] !== '' && strpos($fnName, 'inline') === false)
                    ? (' <- ' . substr($args[1], 0, 90)) : '';
                $r['tpl'][] = $fnName . '(' . $handle . ')' . $src . ' @L' . $ln;
            }
        }
    }
    if (strpos($cleanCode, 'do_action') !== false || strpos($cleanCode, 'apply_filters') !== false) {
        if (preg_match_all('/\b(do_action|apply_filters)\s*\(\s*([^,\)]+)/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                if (!fs_is_standalone_call($cleanCode, $h[0][1])) continue;
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $curCls = fs_class_at_line($classRanges, $ln);
                $r['tpl'][] = 'fires ' . $h[1][0] . '(' . fs_fmt_hook_arg(trim($h[2][0]), $constMap, $curCls) . ') @L' . $ln;
            }
        }
    }
    $kw = array();
    foreach (array('have_posts', 'WP_Query', 'get_posts', 'the_content', 'wp_head', 'wp_footer', 'wp_nav_menu', 'comments_template', 'get_search_form', 'wp_body_open') as $w) {
        if (strpos($cleanCode, $w) !== false) $kw[] = $w;
    }
    if ($kw) $r['tpl'][] = 'WP functions: ' . implode(', ', $kw);

    $r['hooks']       = array_values(array_unique($r['hooks']));
    $r['removals']    = array_values(array_unique($r['removals']));
    $r['lifecycle']   = array_values(array_unique($r['lifecycle']));
    $r['security']    = array_values(array_unique($r['security']));
    $r['ajax']        = array_values(array_unique($r['ajax']));
    $r['rest_routes'] = array_values(array_unique($r['rest_routes']));
    $r['cron']        = array_values(array_unique($r['cron']));
    $r['wp']          = array_values(array_unique($r['wp']));
    $r['tpl']         = array_values(array_unique($r['tpl']));

    // OpenCart 2/3/4 specific extraction + generic CMS/Security/HTTP/Queues extraction
    fs_analyze_php_opencart($cleanCode, $r, $detail);
    fs_analyze_php_generic($cleanCode, $r, $constMap, $classRanges, $detail);
    return $r;
}

/**
 * Extract OpenCart 2.x / 3.x / 4.x specific patterns from comment-stripped PHP code.
 */
function fs_analyze_php_opencart($cleanCode, &$r, $detail = 'standard') {
    $cap = ($detail === 'deep') ? 60 : 25;
    $layoutSet = array(
        'controller(common/header)'         => 1,
        'controller(common/footer)'         => 1,
        'controller(common/column_left)'    => 1,
        'controller(common/column_right)'   => 1,
        'controller(common/content_top)'    => 1,
        'controller(common/content_bottom)' => 1,
    );

    // 1. Loads (detect dynamic suffix concat with * and collapse standard 6 layout controllers)
    if (strpos($cleanCode, '->load->') !== false) {
        if (preg_match_all('/\$this->load->(model|controller|view|language|library|helper)\s*\(\s*([\'"])([^\'"]+)\2(\s*\.)?/', $cleanCode, $m, PREG_SET_ORDER)) {
            $layoutCount = 0;
            $rawLoads = array();
            foreach ($m as $h) {
                $target = $h[3] . (!empty($h[4]) ? '*' : '');
                $item = $h[1] . '(' . $target . ')';
                if (isset($layoutSet[$item])) {
                    $layoutCount++;
                }
                $rawLoads[] = $item;
            }
            $rawLoads = array_values(array_unique($rawLoads));
            if ($layoutCount >= 3) {
                $filtered = array();
                $collapsed = 0;
                foreach ($rawLoads as $ld) {
                    if (isset($layoutSet[$ld])) { $collapsed++; continue; }
                    $filtered[] = $ld;
                }
                $filtered[] = 'layout(' . $collapsed . ')';
                $r['oc_loads'] = $filtered;
            } else {
                $r['oc_loads'] = $rawLoads;
            }
        }
    }

    // 2. OpenCart Controller Action Entry Points & JSON/AJAX Endpoint Detection
    if (!empty($r['classes'])) {
        $lines = explode("\n", $cleanCode);
        foreach ($r['classes'] as $cn => $cMeta) {
            if (empty($cMeta['ext']) || !preg_match('/\bextends\s+(?:\\\\?Opencart\\\\System\\\\Engine\\\\)?Controller\b/i', $cMeta['ext'])) {
                continue;
            }
            $actions = array();
            foreach ($cMeta['methods'] as $mSig) {
                if (!preg_match('/^public\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(/', $mSig, $mm)) continue;
                $mName = $mm[1];
                if (strpos($mName, '__') === 0) continue;

                $isJson = false;
                if (preg_match('/@L(\d+)-L(\d+)/', $mSig, $lm)) {
                    $body = implode("\n", array_slice($lines, max(0, (int)$lm[1] - 1), ((int)$lm[2] - (int)$lm[1]) + 1));
                    if (stripos($body, 'application/json') !== false || preg_match('/->setOutput\s*\(\s*json_encode\b/', $body)) {
                        $isJson = true;
                    }
                }
                $actions[] = $mName . ($isJson ? '[JSON]' : '');
                if ($isJson) {
                    $r['ajax'][] = 'OC_JSON ' . $cn . '::' . $mName . '()';
                }
            }
            if ($actions) {
                $r['routes'][] = 'OC_CTRL ' . $cn . ' -> ' . implode(', ', $actions);
            }
        }
        unset($lines);
    }

    // 3. Events
    if (strpos($cleanCode, '->event->') !== false) {
        if (preg_match_all('/\$this->event->(register|trigger|unregister)\s*\(/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                $openPos = $h[0][1] + strlen($h[0][0]) - 1;
                $args = fs_split_call_args(fs_extract_call_args($cleanCode, $openPos));
                if (!$args) continue;
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $extra = isset($args[1]) ? (' -> ' . substr($args[1], 0, 80)) : '';
                $r['oc_events'][] = $h[1][0] . "('" . trim($args[0], "'\"") . "')" . $extra . ' @L' . $ln;
            }
        }
    }
    if (strpos($cleanCode, 'addEvent') !== false) {
        if (preg_match_all('/->addEvent\s*\(\s*([\'"])([^\'"]+)\1\s*,\s*([\'"])([^\'"]+)\3\s*,\s*([\'"])([^\'"]+)\5/', $cleanCode, $m, PREG_SET_ORDER)) {
            foreach ($m as $h) {
                $r['oc_events'][] = 'addEvent(' . $h[2] . ': ' . $h[4] . ' -> ' . $h[6] . ')';
            }
        }
        if (preg_match_all('/->addEvent\s*\(\s*(?:\[|array\s*\()([\s\S]{1,400}?)(?:\]|\))\s*\)/', $cleanCode, $m, PREG_SET_ORDER)) {
            foreach ($m as $h) {
                $trg = preg_match('/[\'"]trigger[\'"]\s*=>\s*[\'"]([^\'"]+)[\'"]/', $h[1], $mt) ? $mt[1] : '';
                $act = preg_match('/[\'"]action[\'"]\s*=>\s*[\'"]([^\'"]+)[\'"]/', $h[1], $ma) ? $ma[1] : '';
                if ($trg !== '' || $act !== '') {
                    $r['oc_events'][] = 'addEvent(' . $trg . ' -> ' . $act . ')';
                }
            }
        }
    }

    // 4. OpenCart Security & Auth Checks (Admin + Catalog)
    if (strpos($cleanCode, 'hasPermission') !== false) {
        if (preg_match_all('/\$this->user->hasPermission\s*\(\s*([\'"])([^\'"]+)\1\s*,\s*([\'"])([^\'"]+)\3/', $cleanCode, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
            foreach ($m as $h) {
                $ln = substr_count($cleanCode, "\n", 0, $h[0][1]) + 1;
                $r['security'][] = 'oc_permission(' . $h[2][0] . ': ' . $h[4][0] . ') @L' . $ln;
            }
        }
    }
    $hasNotLogged = (bool)preg_match('/!\s*\$this->customer->isLogged\s*\(\s*\)/', $cleanCode);
    $strippedNeg  = preg_replace('/!\s*\$this->customer->isLogged\s*\(\s*\)/', '', $cleanCode);
    $hasLogged    = (bool)preg_match('/\$this->customer->isLogged\s*\(\s*\)/', $strippedNeg);

    if ($hasNotLogged) {
        $r['security'][] = 'oc_auth(require_customer_login)';
    } elseif ($hasLogged) {
        $r['security'][] = 'oc_auth(check_customer_logged)';
    }

    foreach (array('customer->login', 'customer->logout', 'user->isLogged') as $authCall) {
        if (strpos($cleanCode, '$this->' . $authCall) !== false) {
            $r['security'][] = 'oc_auth(' . $authCall . ')';
        }
    }
    if (strpos($cleanCode, 'extension/captcha/') !== false) {
        $r['security'][] = 'oc_captcha(extension/captcha/*)';
    }

    // 5. OpenCart Request Inputs & Session Keys
    if (strpos($cleanCode, '->request->') !== false || strpos($cleanCode, '->session->data') !== false) {
        if (preg_match_all('/\$this->request->post\s*\[\s*([\'"])([^\'"]+)\1\s*\]/', $cleanCode, $m)) {
            $r['oc_inputs'][] = 'POST: ' . implode(', ', array_slice(array_values(array_unique($m[2])), 0, $cap));
        }
        if (preg_match_all('/\$this->request->get\s*\[\s*([\'"])([^\'"]+)\1\s*\]/', $cleanCode, $m)) {
            $r['oc_inputs'][] = 'GET: ' . implode(', ', array_slice(array_values(array_unique($m[2])), 0, $cap));
        }
        if (preg_match_all('/\$this->session->data\s*\[\s*([\'"])([^\'"]+)\1\s*\]/', $cleanCode, $m)) {
            $r['oc_inputs'][] = 'Session: ' . implode(', ', array_slice(array_values(array_unique($m[2])), 0, $cap));
        }
    }

    // 6. Redirects vs Outgoing Links (kept out of global App Routes noise)
    if (strpos($cleanCode, '->response->redirect') !== false) {
        if (preg_match_all('/\$this->response->redirect\s*\(\s*\$this->url->link\s*\(\s*([\'"])([^\'"]+)\1(\s*\.)?/', $cleanCode, $m, PREG_SET_ORDER)) {
            $reds = array();
            foreach ($m as $h) $reds[] = $h[2] . (!empty($h[3]) ? '*' : '');
            $reds = array_values(array_unique($reds));
            if ($reds) $r['oc_inputs'][] = 'Redirects: ' . implode(', ', $reds);
        }
    }
    if (strpos($cleanCode, '->url->link') !== false) {
        if (preg_match_all('/\$this->url->link\s*\(\s*([\'"])([^\'"]+)\1(\s*\.)?/', $cleanCode, $m, PREG_SET_ORDER)) {
            $links = array();
            foreach ($m as $h) {
                $lk = $h[2] . (!empty($h[3]) ? '*' : '');
                if ($lk === 'common/home') continue;
                $links[] = $lk;
            }
            $r['oc_links'] = array_slice(array_values(array_unique($links)), 0, $cap);
        }
    }

    // 7. Config Keys & DB Tables
    if (strpos($cleanCode, '->config->get') !== false) {
        if (preg_match_all('/\$this->config->get\s*\(\s*([\'"])([^\'"]+)\1\s*\)/', $cleanCode, $m)) {
            $r['oc_settings'] = array_slice(array_values(array_unique($m[2])), 0, $cap);
        }
    }
    if (strpos($cleanCode, 'DB_PREFIX') !== false) {
        if (preg_match_all('/DB_PREFIX\s*\.\s*[\'"]([a-zA-Z0-9_]+)[\'"]/', $cleanCode, $m)) {
            $r['oc_tables'] = array_values(array_unique($m[1]));
        }
    }

    $r['oc_loads']  = array_values(array_unique($r['oc_loads']));
    $r['oc_events'] = array_values(array_unique($r['oc_events']));
    $r['security']  = array_values(array_unique($r['security']));
    $r['routes']    = array_values(array_unique($r['routes']));
    $r['ajax']      = array_values(array_unique($r['ajax']));
}

/* ============================ Lightweight Non-PHP Analyzers ============================ */

function fs_strip_c_comments($code) {
    // Strip /* ... */ and // ... while avoiding URLs like http://
    $code = preg_replace('/\/\*[\s\S]*?\*\//', '', $code);
    $code = preg_replace('/(^|[^:])\/\/[^\r\n]*/m', '$1', $code);
    return $code;
}

function fs_extract_markers_text($code, $markers) {
    $out = array();
    if (!preg_match('/\b(' . $markers . ')\b/', $code)) return $out;
    foreach (preg_split('/\r?\n/', $code) as $idx => $line) {
        if (preg_match('/(?:\/\/|\/\*|#|<!--|--)\s*.*?\b(' . $markers . ')\b[\s:\-]*(.*)$/', $line, $m)) {
            $out[] = $m[1] . ' (L' . ($idx + 1) . '): ' . trim(preg_replace('/(\*\/|-->)\s*$/', '', $m[2]));
        }
    }
    return $out;
}

function fs_analyze_js($file, $markers) {
    $code = @file_get_contents($file);
    if ($code === false) return null;

    // Strip comments while preserving newlines for accurate line numbers
    $clean = preg_replace_callback('/\/\*[\s\S]*?\*\//', 'fs_preserve_newlines_cb', $code);
    $clean = preg_replace('/(^|[^:])\/\/[^\r\n]*/m', '$1', $clean);

    $r = array(
        'lang'      => 'js',
        'lines'     => ($code === '') ? 0 : (substr_count($code, "\n") + 1),
        'imports'   => array(),
        'exports'   => array(),
        'symbols'   => array(),
        'wp_js'     => array(),
        'endpoints' => array(),
        'markers'   => fs_extract_markers_text($code, $markers),
    );

    if (preg_match_all('/^\s*import\s+(.+?)\s+from\s+[\'"]([^\'"]+)[\'"]/m', $clean, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $r['imports'][] = trim(preg_replace('/\s+/', ' ', $h[1])) . ' from "' . $h[2] . '"';
    }
    if (preg_match_all('/\brequire\s*\(\s*[\'"]([^\'"]+)[\'"]\s*\)/', $clean, $m)) {
        foreach (array_unique($m[1]) as $rq) $r['imports'][] = 'require("' . $rq . '")';
    }
    if (preg_match_all('/^\s*export\s+(default\s+)?(async\s+)?(function|class|const|let|var|interface|type)\s+([A-Za-z0-9_$]+)/m', $clean, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $r['exports'][] = trim($h[1] . $h[3] . ' ' . $h[4]);
    }

    // Named function declarations
    if (preg_match_all('/^\s*(?:export\s+)?(?:async\s+)?function\s+([A-Za-z0-9_$]+)\s*\(([^)\r\n]{0,80})\)/m', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            $r['symbols'][] = 'function ' . $h[1][0] . '(' . trim($h[2][0]) . ') @L' . $ln;
        }
    }
    // Classes
    if (preg_match_all('/^\s*(?:export\s+)?class\s+([A-Za-z0-9_$]+)(?:\s+extends\s+([A-Za-z0-9_$.]+))?/m', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            $r['symbols'][] = 'class ' . $h[1][0] . (!empty($h[2][0]) ? ' extends ' . $h[2][0] : '') . ' @L' . $ln;
        }
    }
    // Arrow functions & function expressions (const/let/var/window.X = function(...))
    if (preg_match_all('/^\s*(?:export\s+)?(?:(?:const|let|var)\s+|window\.)([A-Za-z0-9_$.]+)\s*=\s*(?:async\s+)?(?:function\s*\(([^)\r\n]{0,60})\)|\(([^)\r\n]{0,60})\)\s*=>)/m', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            $args = isset($h[3][0]) && $h[3][0] !== '' ? $h[3][0] : (isset($h[2][0]) ? $h[2][0] : '');
            $r['symbols'][] = $h[1][0] . '(' . trim($args) . ') @L' . $ln;
        }
    }
    // Object literal methods (foo: function(...))
    $jsReserved = array('if' => 1, 'for' => 1, 'while' => 1, 'switch' => 1, 'catch' => 1, 'return' => 1, 'default' => 1);
    if (preg_match_all('/^\s*([A-Za-z_$][A-Za-z0-9_$]*)\s*:\s*(?:async\s+)?function\s*\(([^)\r\n]{0,60})\)/m', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            if (isset($jsReserved[$h[1][0]])) continue;
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            $r['symbols'][] = '.' . $h[1][0] . '(' . trim($h[2][0]) . ') @L' . $ln;
        }
    }

    // WordPress Block Editor / JS Hooks registrations
    if (preg_match_all('/\b(registerPlugin|registerBlockType|addFilter|addAction)\s*\(\s*([\'"])([^\'"]+)\2/', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            $r['wp_js'][] = $h[1][0] . "('" . $h[3][0] . "') @L" . $ln;
        }
    }

    // API & AJAX calls: fetch, axios, jQuery $.ajax/$.post/$.get, wp.apiFetch
    if (preg_match_all('/\b(?:fetch|axios\.(?:get|post|put|patch|delete)|(?:\$|jQuery)\.(?:get|post|getJSON))\s*\(\s*([\'`"])([^\'`"\r\n]{1,120})\1/', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            $r['endpoints'][] = $h[2][0] . ' @L' . $ln;
        }
    }
    if (preg_match_all('/\b(?:\$|jQuery)\.ajax\s*\(\s*\{([\s\S]{1,400}?)\}/', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            if (preg_match('/\burl\s*:\s*([\'`"]?)([^\'`",\r\n\}]{1,100})\1/', $h[1][0], $um)) {
                $r['endpoints'][] = 'ajax:' . trim($um[2]) . ' @L' . $ln;
            }
        }
    }
    if (preg_match_all('/\bapiFetch\s*\(\s*\{([\s\S]{1,300}?)\}/', $clean, $m, PREG_SET_ORDER | PREG_OFFSET_CAPTURE)) {
        foreach ($m as $h) {
            $ln = substr_count($clean, "\n", 0, $h[0][1]) + 1;
            if (preg_match('/\b(?:path|url)\s*:\s*([\'`"])([^\'`"\r\n]{1,100})\1/', $h[1][0], $pm)) {
                $r['endpoints'][] = 'apiFetch:' . $pm[2] . ' @L' . $ln;
            }
        }
    }

    $r['imports']   = array_values(array_unique($r['imports']));
    $r['exports']   = array_values(array_unique($r['exports']));
    $r['symbols']   = array_slice(array_values(array_unique($r['symbols'])), 0, 60);
    $r['wp_js']     = array_values(array_unique($r['wp_js']));
    $r['endpoints'] = array_values(array_unique($r['endpoints']));
    return $r;
}

function fs_preserve_newlines_cb($m) {
    return str_repeat("\n", substr_count($m[0], "\n"));
}

function fs_analyze_sql($file, $markers) {
    $code = @file_get_contents($file);
    if ($code === false) return null;
    $r = array(
        'lang'    => 'sql',
        'lines'   => ($code === '') ? 0 : (substr_count($code, "\n") + 1),
        'tables'  => fs_extract_sql_tables($code),
        'views'   => array(),
        'alters'  => array(),
        'markers' => fs_extract_markers_text($code, $markers),
    );
    if (preg_match_all('/CREATE(?:\s+OR\s+REPLACE)?\s+VIEW\s+[`"\[]?([A-Za-z0-9_.\-]+)[`"\]]?/i', $code, $m)) {
        $r['views'] = array_values(array_unique($m[1]));
    }
    if (preg_match_all('/ALTER\s+TABLE\s+[`"\[]?([A-Za-z0-9_.\-]+)[`"\]]?/i', $code, $m)) {
        $r['alters'] = array_values(array_unique($m[1]));
    }
    return $r;
}

function fs_analyze_css($file, $markers) {
    $code = @file_get_contents($file);
    if ($code === false) return null;
    $r = array(
        'lang'      => 'css',
        'lines'     => ($code === '') ? 0 : (substr_count($code, "\n") + 1),
        'imports'   => array(),
        'vars'      => array(),
        'media_cnt' => 0,
        'markers'   => fs_extract_markers_text($code, $markers),
    );
    if (preg_match_all('/@(?:import|use|forward)\s+[\'"]([^\'"]+)[\'"]/', $code, $m)) {
        $r['imports'] = array_values(array_unique($m[1]));
    }
    if (preg_match_all('/(--[A-Za-z0-9\-_]+)\s*:/', $code, $m)) {
        $r['vars'] = array_slice(array_values(array_unique($m[1])), 0, 30);
    }
    if (preg_match_all('/@media\b/', $code, $m)) {
        $r['media_cnt'] = count($m[0]);
    }
    return $r;
}

/**
 * Analyze Twig template files (OpenCart 3.x / 4.x).
 *
 * @param string $file
 * @param string $markers
 * @return array|null
 */
function fs_analyze_twig($file, $markers) {
    $code = @file_get_contents($file);
    if ($code === false) return null;

    $r = array(
        'lang'      => 'twig',
        'lines'     => ($code === '') ? 0 : (substr_count($code, "\n") + 1),
        'includes'  => array(),
        'blocks'    => array(),
        'vars'      => array(),
        'routes'    => array(),
        'markers'   => fs_extract_markers_text($code, $markers),
    );

    if (preg_match_all('/\{%-?\s*(extends|include|embed|import|from)\s+[\'"]([^\'"]+)[\'"]/', $code, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $r['includes'][] = $h[1] . '(' . $h[2] . ')';
    }
    if (preg_match_all('/\{%-?\s*(block|macro)\s+([A-Za-z0-9_]+)/', $code, $m, PREG_SET_ORDER)) {
        foreach ($m as $h) $r['blocks'][] = $h[1] . ' ' . $h[2];
    }
    if (preg_match_all('/\{\{\s*([A-Za-z_][A-Za-z0-9_]*)/', $code, $m)) {
        $r['vars'] = array_slice(array_values(array_unique($m[1])), 0, 30);
    }
    if (preg_match_all('/index\.php\?route=([A-Za-z0-9_\/.\-]+)/', $code, $m)) {
        $r['routes'] = array_values(array_unique($m[1]));
    }

    $r['includes'] = array_values(array_unique($r['includes']));
    $r['blocks']   = array_values(array_unique($r['blocks']));
    return $r;
}

/**
 * Analyze PHP-based TPL template files (OpenCart 2.x).
 *
 * @param string $file
 * @param string $markers
 * @return array|null
 */
function fs_analyze_tpl($file, $markers) {
    $code = @file_get_contents($file);
    if ($code === false) return null;

    $r = array(
        'lang'     => 'tpl',
        'lines'    => ($code === '') ? 0 : (substr_count($code, "\n") + 1),
        'includes' => array(),
        'vars'     => array(),
        'routes'   => array(),
        'markers'  => fs_extract_markers_text($code, $markers),
    );

    if (preg_match_all('/\b(?:include|include_once|require|require_once)\s*\(?\s*([^\r\n;]{1,120})/', $code, $m)) {
        foreach ($m[1] as $inc) $r['includes'][] = trim($inc, " \t\r\n);");
    }
    if (preg_match_all('/\$([A-Za-z_][A-Za-z0-9_]*)/', $code, $m)) {
        $skip = array('this' => 1, '_GET' => 1, '_POST' => 1, '_SERVER' => 1, '_SESSION' => 1, '_COOKIE' => 1);
        $vars = array();
        foreach ($m[1] as $v) {
            if (!isset($skip[$v])) $vars[$v] = true;
        }
        $r['vars'] = array_slice(array_keys($vars), 0, 30);
    }
    if (preg_match_all('/index\.php\?route=([A-Za-z0-9_\/.\-]+)/', $code, $m)) {
        $r['routes'] = array_values(array_unique($m[1]));
    }

    $r['includes'] = array_values(array_unique($r['includes']));
    return $r;
}

/**
 * Analyze OpenCart OCMOD (*.ocmod.xml, install.xml) and vQmod XML patches.
 *
 * @param string $file
 * @param string $markers
 * @return array|null
 */
function fs_analyze_ocmod_xml($file, $markers) {
    $code = @file_get_contents($file);
    if ($code === false) return null;

    // Only parse XML files that represent OCMOD / vQmod modifications
    if (stripos(substr($code, 0, 2048), '<modification') === false) {
        return null;
    }

    $r = array(
        'lang'    => 'ocmod',
        'lines'   => ($code === '') ? 0 : (substr_count($code, "\n") + 1),
        'mod'     => array(),
        'targets' => array(),
        'markers' => fs_extract_markers_text($code, $markers),
    );

    foreach (array('name', 'code', 'version', 'author', 'id') as $tag) {
        if (preg_match('/<' . $tag . '>\s*(?:<!\[CDATA\[)?(.*?)(?:\]\]>)?\s*<\/' . $tag . '>/is', $code, $m)) {
            $val = trim(preg_replace('/\s+/', ' ', $m[1]));
            if ($val !== '') $r['mod'][$tag] = $val;
        }
    }

    if (preg_match_all('/<file\b([^>]*)>([\s\S]*?)<\/file>/i', $code, $fm, PREG_SET_ORDER)) {
        foreach ($fm as $f) {
            $path = '';
            $name = '';
            if (preg_match('/\bpath\s*=\s*[\'"]([^\'"]+)[\'"]/i', $f[1], $pm)) $path = $pm[1];
            if (preg_match('/\bname\s*=\s*[\'"]([^\'"]+)[\'"]/i', $f[1], $nm)) $name = $nm[1];
            $target = ($path !== '' && $name !== '') ? (rtrim($path, '/') . '/' . ltrim($name, '/')) : ($path !== '' ? $path : $name);
            $ops = preg_match_all('/<operation\b/i', $f[2], $om);
            if ($target !== '') {
                $r['targets'][] = $target . ' (' . (int)$ops . ' ops)';
            }
        }
    }

    $r['targets'] = array_values(array_unique($r['targets']));
    return $r;
}

/* ============================ Context File Embedding ============================ */

function fs_embed_files($root, $relPaths, $o, $cfg) {
    $embedded = array();
    $rootReal = realpath($root);
    if ($rootReal === false || !$relPaths) return $embedded;
    $rCmp = (DIRECTORY_SEPARATOR === '\\') ? strtolower($rootReal) : $rootReal;
    $rPref = rtrim($rCmp, DIRECTORY_SEPARATOR) . DIRECTORY_SEPARATOR;

    foreach ($relPaths as $rp) {
        $rp = trim(str_replace('\\', '/', $rp), '/');
        if ($rp === '' || fs_is_secret_file($rp, $cfg)) continue;
        $full = $rootReal . DIRECTORY_SEPARATOR . str_replace('/', DIRECTORY_SEPARATOR, $rp);
        if (!is_file($full) || is_link($full)) continue;
        $real = realpath($full);
        if ($real === false) continue;
        $fCmp = (DIRECTORY_SEPARATOR === '\\') ? strtolower($real) : $real;
        if (strpos($fCmp, $rPref) !== 0) continue;

        $sz = (int)@filesize($real);
        $maxBytes = $o['max_embed_kb'] * 1024;
        $content = @file_get_contents($real, false, null, 0, $maxBytes + 1);
        if ($content === false) continue;
        $truncated = (strlen($content) > $maxBytes);
        if ($truncated) $content = substr($content, 0, $maxBytes) . "\n... [truncated at " . $o['max_embed_kb'] . " KB]";
        $embedded[] = array('rel' => $rp, 'size' => $sz, 'truncated' => $truncated, 'content' => $content);
    }
    return $embedded;
}

/**
 * Embed reference files across one or multiple resolved project roots.
 * Supports either "alias/relative/file" or "relative/file" matched in order.
 *
 * @param array $roots    List of array('path' => string, 'alias' => string)
 * @param array $relPaths
 * @param array $o
 * @param array $cfg
 * @return array
 */
function fs_embed_files_multi($roots, $relPaths, $o, $cfg) {
    if (!$relPaths || !$roots) return array();
    if (count($roots) === 1) {
        return fs_embed_files($roots[0]['path'], $relPaths, $o, $cfg);
    }

    $embedded = array();
    $seen = array();
    $byAlias = array();
    foreach ($roots as $rt) {
        $byAlias[$rt['alias']] = $rt['path'];
    }

    foreach ($relPaths as $rp) {
        $rp = trim(str_replace('\\', '/', $rp), '/');
        if ($rp === '' || fs_is_secret_file($rp, $cfg)) continue;

        $slashPos = strpos($rp, '/');
        $matchedRoot = null;
        $innerRel = $rp;

        if ($slashPos !== false) {
            $maybeAlias = substr($rp, 0, $slashPos);
            if (isset($byAlias[$maybeAlias])) {
                $matchedRoot = array('path' => $byAlias[$maybeAlias], 'alias' => $maybeAlias);
                $innerRel = substr($rp, $slashPos + 1);
            }
        }

        if ($matchedRoot !== null) {
            $res = fs_embed_files($matchedRoot['path'], array($innerRel), $o, $cfg);
            foreach ($res as $item) {
                $key = $matchedRoot['alias'] . '/' . $item['rel'];
                if (!isset($seen[$key])) {
                    $seen[$key] = true;
                    $item['rel'] = $key;
                    $embedded[] = $item;
                }
            }
        } else {
            foreach ($roots as $rt) {
                $res = fs_embed_files($rt['path'], array($rp), $o, $cfg);
                if ($res) {
                    $item = $res[0];
                    $key = $rt['alias'] . '/' . $item['rel'];
                    if (!isset($seen[$key])) {
                        $seen[$key] = true;
                        $item['rel'] = $key;
                        $embedded[] = $item;
                    }
                    break;
                }
            }
        }
    }

    return $embedded;
}

/* ============================ Report Builder ============================ */

/**
 * Build a unified structure and code analysis report for one or multiple project roots.
 * Supports OpenCart 2/3/4 area-scoped call graphs and dynamic model registry resolution.
 */
function fs_report($rawPaths, $o, $cfg) {
    $roots = fs_resolve_paths($rawPaths, $cfg);
    if (!$roots) return false;

    $isMulti = (count($roots) > 1);
    $stats = array(
        'total_files'      => 0,
        'total_dirs'       => 0,
        'total_size'       => 0,
        'total_lines'      => 0,
        'analyzed_files'   => 0,
        'skipped_files'    => array(),
        'symlinks_skipped' => 0,
        'by_ext'           => array(),
        'all_sizes'        => array(),
    );

    $projects = array();
    $combinedKids = array();
    $combinedSize = 0;

    $ocAliases = array();
    foreach ($roots as $rt) {
        $oLocal = $o;
        if ($oLocal['gitignore']) {
            $oLocal['git_rules'] = fs_load_gitignore($rt['path']);
        }
        $proj = fs_project_meta($rt['path']);
        if (stripos($proj['type'], 'OpenCart') !== false) {
            $ocAliases[$rt['alias']] = true;
        }
        $projects[] = array(
            'alias'   => $rt['alias'],
            'type'    => $proj['type'],
            'meta'    => $proj['meta'],
            'deps'    => $proj['deps'],
            'signals' => isset($proj['signals']) ? $proj['signals'] : array(),
            'readme'  => isset($proj['readme']) ? $proj['readme'] : '',
            'git'     => fs_git_status($rt['path']),
        );

        if ($isMulti) {
            if (isset($o['exclude_paths'][$rt['alias']])) continue;
            $scan = fs_scan($rt['path'], $oLocal, 1, $rt['alias'], $stats);
            $stats['total_dirs']++;
            $combinedSize += $scan['size'];
            $combinedKids[] = array(
                'n'         => $rt['alias'],
                'd'         => true,
                's'         => $scan['size'],
                'p'         => $rt['path'],
                'rel'       => $rt['alias'],
                'truncated' => false,
                'kids'      => $scan['kids'],
            );
        } else {
            $scan = fs_scan($rt['path'], $oLocal, 1, '', $stats);
            $combinedSize = $scan['size'];
            $combinedKids = $scan['kids'];
        }
    }

    uasort($stats['by_ext'], 'fs_cmp_ext_count');
    usort($stats['all_sizes'], 'fs_cmp_size_desc');
    $stats['largest'] = array_slice($stats['all_sizes'], 0, 10);
    unset($stats['all_sizes']);

    $primaryProj = $projects[0];
    $reportName  = $isMulti ? ('Multi-Root (' . count($roots) . ' projects)') : $primaryProj['alias'];
    $reportType  = $isMulti ? 'Multi-Project Workspace' : $primaryProj['type'];

    $R = array(
        'name'         => $reportName,
        'type'         => $reportType,
        'meta'         => $isMulti ? array() : $primaryProj['meta'],
        'signals'      => $isMulti ? array() : $primaryProj['signals'],
        'deps'         => $isMulti ? array('composer' => array(), 'npm' => array(), 'env_keys' => array()) : $primaryProj['deps'],
        'git'          => $isMulti ? null : $primaryProj['git'],
        'projects'     => $projects,
        'total'        => $combinedSize,
        'stats'        => $stats,
        'kids'         => $combinedKids,
        'tree'         => '',
        'files'        => array(),
        'edges'        => array(),
        'meta_matrix'  => array(),
        'option_defs'  => array(),
        'entry_points' => array(
            'rest_routes'  => array(),
            'routes'       => array(),
            'ajax'         => array(),
            'shortcodes'   => array(),
            'cpts_tax'     => array(),
            'admin_ui'     => array(),
            'lifecycle'    => array(),
            'security'     => array(),
            'outbound'     => array(),
            'queues'       => array(),
            'cron'         => array(),
            'oc_events'    => array(),
            'oc_ocmods'    => array(),
            'oc_db_tables' => array(),
            'sql_tables'   => array(),
        ),
        'embedded'     => array(),
    );

    $buf = array($R['name'] . '/');
    fs_tree_lines($buf, $combinedKids, $o, '');
    $R['tree'] = implode("\n", $buf);

    $phpFiles = array();
    $otherFiles = array();
    if ($o['symbols'] || $o['other']) {
        fs_collect_files($combinedKids, $phpFiles, $otherFiles);
    }

    $allFull = array();
    $byShort = array();
    $allCalls = array();
    $classParents = array();
    $ocTableSet = array();

    if ($o['symbols']) {
        foreach ($phpFiles as $f) {
            $rel = $f['rel'];
            $area = '';
            if ($isMulti) {
                $topAlias = strtok($rel, '/');
                if (!empty($ocAliases[$topAlias])) $area = fs_oc_area_from_rel($rel);
            } elseif (!empty($ocAliases)) {
                $area = fs_oc_area_from_rel($rel);
            }
            $isSecret = fs_is_secret_file($rel, $cfg);
            $info = array('rel' => $rel, 'size' => $f['s'], 'lang' => 'php', 'skipped' => false, 'a' => null);

            if ($f['s'] > $o['max_kb'] * 1024) {
                $info['skipped'] = true;
                $R['stats']['skipped_files'][] = array('rel' => $rel, 'size' => $f['s'], 'reason' => 'Exceeds max_kb (' . $o['max_kb'] . ' KB)');
            } else {
                $a = fs_analyze_php($f['p'], $o['markers'], $o['detail'], $isSecret);
                $info['a'] = $a;
                if ($a) {
                    $R['stats']['analyzed_files']++;
                    $R['stats']['total_lines'] += $a['lines'];

                    foreach ($a['classes'] as $cn => $cMeta) {
                        if (!empty($cMeta['ext']) && preg_match('/\bextends\s+([\\\\A-Za-z0-9_]+)/', $cMeta['ext'], $pm)) {
                            $clsKey = ($area !== '' && strpos($cn, '\\') === false) ? ($area . ':' . $cn) : $cn;
                            $classParents[$clsKey] = ltrim($pm[1], '\\');
                        }
                    }

                    foreach ($a['defined'] as $full => $metaDef) {
                        $gKey = ($area !== '' && strpos($full, '\\') === false && strpos($full, '::') !== false)
                            ? ($area . ':' . $full) : $full;
                        $allFull[$gKey] = $area;
                        $sh = $metaDef['short'];
                        if (!isset($byShort[$sh])) $byShort[$sh] = array();
                        $byShort[$sh][] = array('key' => $gKey, 'raw' => $full, 'area' => $area);
                    }
                    foreach ($a['calls'] as $caller => $cl) {
                        $cKeyCaller = ($area !== '' && strpos($caller, '\\') === false && strpos($caller, '::') !== false)
                            ? ($area . ':' . $caller) : $caller;
                        if (!isset($allCalls[$cKeyCaller])) {
                            $allCalls[$cKeyCaller] = array('area' => $area, 'calls' => array());
                        }
                        foreach ($cl as $ck => $cData) {
                            $allCalls[$cKeyCaller]['calls'][$ck] = $cData;
                        }
                    }

                    foreach ($a['rest_routes'] as $rr) $R['entry_points']['rest_routes'][] = $rr . ' [' . $rel . ']';
                    foreach ($a['ajax'] as $ax)        $R['entry_points']['ajax'][] = $ax . ' [' . $rel . ']';
                    foreach ($a['routes'] as $rt)      $R['entry_points']['routes'][] = $rt . ' [' . $rel . ']';
                    foreach ($a['lifecycle'] as $lc)   $R['entry_points']['lifecycle'][] = $lc . ' [' . $rel . ']';
                    foreach ($a['security'] as $sc)    $R['entry_points']['security'][] = $sc . ' [' . $rel . ']';
                    foreach ($a['outbound'] as $ob)    $R['entry_points']['outbound'][] = $ob . ' [' . $rel . ']';
                    foreach ($a['queues'] as $qu)      $R['entry_points']['queues'][] = $qu . ' [' . $rel . ']';
                    foreach ($a['cron'] as $cr)        $R['entry_points']['cron'][] = $cr . ' [' . $rel . ']';
                    foreach ($a['sql_tables'] as $tb)  $R['entry_points']['sql_tables'][] = $tb . ' [' . $rel . ']';
                    foreach ($a['oc_events'] as $ev)   $R['entry_points']['oc_events'][] = $ev . ' [' . $rel . ']';
                    foreach ($a['oc_tables'] as $tb)   $ocTableSet[$tb] = true;

                    foreach ($a['wp'] as $w) {
                        if (strpos($w, 'add_shortcode') === 0) $R['entry_points']['shortcodes'][] = $w . ' [' . $rel . ']';
                        elseif (strpos($w, 'register_post_type') === 0 || strpos($w, 'register_taxonomy') === 0 || strpos($w, 'register_block_type') === 0) $R['entry_points']['cpts_tax'][] = $w . ' [' . $rel . ']';
                        elseif (strpos($w, 'add_menu_page') === 0 || strpos($w, 'add_submenu_page') === 0 || strpos($w, 'add_meta_box') === 0 || strpos($w, 'register_setting') === 0 || strpos($w, 'add_settings_field') === 0) $R['entry_points']['admin_ui'][] = $w . ' [' . $rel . ']';
                    }

                    // Aggregate Meta Key Read/Write Matrix
                    if (!empty($a['meta_ops']['write'])) {
                        foreach ($a['meta_ops']['write'] as $mk) {
                            if (!isset($R['meta_matrix'][$mk])) $R['meta_matrix'][$mk] = array('w' => array(), 'r' => array());
                            $R['meta_matrix'][$mk]['w'][$rel] = true;
                        }
                    }
                    if (!empty($a['meta_ops']['read'])) {
                        foreach ($a['meta_ops']['read'] as $mk) {
                            if (!isset($R['meta_matrix'][$mk])) $R['meta_matrix'][$mk] = array('w' => array(), 'r' => array());
                            $R['meta_matrix'][$mk]['r'][$rel] = true;
                        }
                    }

                    // Aggregate option keys + defaults across all files
                    if (!empty($a['option_defs'])) {
                        foreach ($a['option_defs'] as $ok => $ov) {
                            if (!isset($R['option_defs'][$ok]) || $R['option_defs'][$ok] === '(no default)') {
                                $R['option_defs'][$ok] = $ov;
                            }
                        }
                    }
                }
            }
            $R['files'][] = $info;
        }
    }

    ksort($R['meta_matrix']);
    ksort($R['option_defs']);

    if ($ocTableSet) {
        $R['entry_points']['oc_db_tables'] = array_keys($ocTableSet);
        sort($R['entry_points']['oc_db_tables']);
    }

    if ($o['other']) {
        foreach ($otherFiles as $f) {
            $rel = $f['rel'];
            $ext = isset($f['ext']) ? $f['ext'] : strtolower(pathinfo($f['n'], PATHINFO_EXTENSION));
            $info = array('rel' => $rel, 'size' => $f['s'], 'lang' => $ext, 'skipped' => false, 'a' => null);
            if ($f['s'] > $o['max_kb'] * 1024) {
                $info['skipped'] = true;
                $R['stats']['skipped_files'][] = array('rel' => $rel, 'size' => $f['s'], 'reason' => 'Exceeds max_kb (' . $o['max_kb'] . ' KB)');
                $R['files'][] = $info;
                continue;
            }

            if ($ext === 'sql') {
                $a = fs_analyze_sql($f['p'], $o['markers']);
            } elseif ($ext === 'css' || $ext === 'scss') {
                $a = fs_analyze_css($f['p'], $o['markers']);
            } elseif ($ext === 'twig') {
                $a = fs_analyze_twig($f['p'], $o['markers']);
            } elseif ($ext === 'tpl') {
                $a = fs_analyze_tpl($f['p'], $o['markers']);
            } elseif ($ext === 'xml') {
                $a = fs_analyze_ocmod_xml($f['p'], $o['markers']);
                if ($a === null) continue;
            } else {
                $a = fs_analyze_js($f['p'], $o['markers']);
            }

            $info['a'] = $a;
            if ($a) {
                $R['stats']['analyzed_files']++;
                $R['stats']['total_lines'] += $a['lines'];
                if ($ext === 'sql' && !empty($a['tables'])) {
                    foreach ($a['tables'] as $tb) $R['entry_points']['sql_tables'][] = $tb . ' [' . $rel . ']';
                } elseif ($a['lang'] === 'ocmod') {
                    $modLabel = !empty($a['mod']['name']) ? $a['mod']['name'] : basename($rel);
                    $R['entry_points']['oc_ocmods'][] = $modLabel . ' -> ' . count($a['targets']) . ' target(s) [' . $rel . ']';
                }
            }
            $R['files'][] = $info;
        }
    }

    // Receiver-aware, Area-scoped, Parent-aware & OpenCart Registry-aware Call Graph
    if ($o['symbols'] && $o['calls'] && $o['detail'] !== 'compact') {
        $seen = array();
        foreach ($allCalls as $caller => $cInfo) {
            $callerArea = $cInfo['area'];
            $callerNoArea = ($callerArea !== '' && strpos($caller, $callerArea . ':') === 0)
                ? substr($caller, strlen($callerArea) + 1) : $caller;
            $cls = (strpos($callerNoArea, '::') !== false) ? substr($callerNoArea, 0, strpos($callerNoArea, '::')) : '';
            $clsKey = ($callerArea !== '' && $cls !== '' && strpos($cls, '\\') === false) ? ($callerArea . ':' . $cls) : $cls;
            $ns  = (strpos($cls, '\\') !== false) ? substr($cls, 0, strrpos($cls, '\\')) : '';

            foreach ($cInfo['calls'] as $cData) {
                $recv = $cData['recv'];
                $name = $cData['name'];
                $to = null;

                if (strpos($recv, '$oc_model:') === 0) {
                    $prop = substr($recv, 10);
                    $parts = explode('_', substr($prop, 6));
                    $oc23Class = 'Model' . implode('', array_map('ucfirst', $parts));
                    $oc4Suffix = '\\Model\\' . implode('\\', array_map('ucfirst', $parts));

                    $candScoped = ($callerArea !== '') ? ($callerArea . ':' . $oc23Class . '::' . $name) : '';
                    if ($candScoped !== '' && isset($allFull[$candScoped])) {
                        $to = $candScoped;
                    } elseif (isset($allFull[$oc23Class . '::' . $name])) {
                        $to = $oc23Class . '::' . $name;
                    } elseif (isset($byShort[$name])) {
                        $matches = array();
                        foreach ($byShort[$name] as $item) {
                            $targetSuff = $oc4Suffix . '::' . $name;
                            if (substr($item['raw'], -strlen($targetSuff)) === $targetSuff) {
                                if ($callerArea === '' || $item['area'] === $callerArea) $matches[] = $item['key'];
                            }
                        }
                        if (count($matches) === 1) $to = $matches[0];
                    }
                } elseif ($recv === 'parent' && $clsKey !== '' && isset($classParents[$clsKey])) {
                    $parentCls = $classParents[$clsKey];
                    $cand = $parentCls . '::' . $name;
                    $scopedCand = ($callerArea !== '' && strpos($cand, '\\') === false) ? ($callerArea . ':' . $cand) : $cand;
                    if (isset($allFull[$scopedCand])) {
                        $to = $scopedCand;
                    } elseif (isset($allFull[$cand])) {
                        $to = $cand;
                    } elseif ($ns !== '' && isset($allFull[$ns . '\\' . $cand])) {
                        $to = $ns . '\\' . $cand;
                    } elseif (isset($byShort[$name])) {
                        $matches = array();
                        foreach ($byShort[$name] as $item) {
                            if (substr($item['raw'], -strlen('\\' . $cand)) === '\\' . $cand || $item['raw'] === $cand) {
                                $matches[] = $item['key'];
                            }
                        }
                        if (count($matches) === 1) $to = $matches[0];
                    }
                } elseif (($recv === '$this' || $recv === 'self' || $recv === 'static') && $cls !== '') {
                    $sameKey = ($callerArea !== '' && strpos($cls, '\\') === false)
                        ? ($callerArea . ':' . $cls . '::' . $name) : ($cls . '::' . $name);
                    if (isset($allFull[$sameKey])) $to = $sameKey;
                } elseif ($recv !== '' && $recv[0] !== '$' && $recv !== 'parent') {
                    $cand = ltrim($recv, '\\') . '::' . $name;
                    $scopedCand = ($callerArea !== '' && strpos($cand, '\\') === false) ? ($callerArea . ':' . $cand) : $cand;
                    if (isset($allFull[$scopedCand])) {
                        $to = $scopedCand;
                    } elseif (isset($allFull[$cand])) {
                        $to = $cand;
                    } elseif ($ns !== '' && isset($allFull[$ns . '\\' . $cand])) {
                        $to = $ns . '\\' . $cand;
                    } elseif (isset($byShort[$name])) {
                        $matches = array();
                        foreach ($byShort[$name] as $item) {
                            if (substr($item['raw'], -strlen('\\' . $cand)) === '\\' . $cand || $item['raw'] === $cand) {
                                $matches[] = $item['key'];
                            }
                        }
                        if (count($matches) === 1) $to = $matches[0];
                    }
                } elseif ($recv === '') {
                    if (isset($allFull[$name])) {
                        $to = $name;
                    } elseif ($ns !== '' && isset($allFull[$ns . '\\' . $name])) {
                        $to = $ns . '\\' . $name;
                    } elseif (isset($byShort[$name]) && count($byShort[$name]) === 1 && strpos($byShort[$name][0]['raw'], '::') === false) {
                        $to = $byShort[$name][0]['key'];
                    }
                } else {
                    if (isset($byShort[$name])) {
                        $sameArea = array();
                        foreach ($byShort[$name] as $item) {
                            if ($callerArea !== '' && $item['area'] === $callerArea) $sameArea[] = $item['key'];
                        }
                        if (count($sameArea) === 1) $to = $sameArea[0];
                        elseif (count($byShort[$name]) === 1) $to = $byShort[$name][0]['key'];
                    }
                }

                if ($to !== null && $to !== $caller && !isset($seen[$caller . '>' . $to])) {
                    $seen[$caller . '>' . $to] = 1;
                    $R['edges'][] = array($caller, $to);
                }
            }
        }
    }

    // Embed requested files, or auto-embed README in standard/deep mode if none specified
    if (!empty($o['include_files'])) {
        $R['embedded'] = fs_embed_files_multi($roots, $o['include_files'], $o, $cfg);
    }

    return $R;
}

function fs_cmp_ext_count($a, $b) {
    if ($a['count'] === $b['count']) return 0;
    return ($a['count'] > $b['count']) ? -1 : 1;
}

function fs_cmp_size_desc($a, $b) {
    if ($a['size'] === $b['size']) return 0;
    return ($a['size'] > $b['size']) ? -1 : 1;
}

/* ============================ Renderers ============================ */

function fs_md($R, $o) {
    $out = '';

    if ($o['prompt_header']) {
        $out .= "> **LLM Context Guide:** This document summarizes the architecture, dependencies, entry points, REST/security contracts, data/meta flows, file tree, and code symbols of `{$R['name']}` ({$R['type']}). Method line ranges (`@Lstart-Lend`) indicate exact locations — request only the relevant line slices when proposing edits.\n\n";
    }

    $out .= "# Project Structure: " . $R['name'] . "\n\n";
    if (!empty($o['overview'])) {
        $out .= "## Overview\n\n";
        $out .= "- **Type:** " . $R['type'] . "\n";
        foreach ($R['meta'] as $k => $v) $out .= "- **$k:** $v\n";
        if (!empty($R['signals'])) {
            $sigParts = array();
            foreach ($R['signals'] as $sk => $sv) {
                if ($sv) $sigParts[] = '`' . $sk . '`';
            }
            if ($sigParts) {
                $out .= "- **Project Signals:** " . implode(', ', $sigParts) . "\n";
            }
        }
        $st = $R['stats'];
        $out .= "- **Files / Dirs:** " . $st['total_files'] . " files, " . $st['total_dirs'] . " directories (" . fs_size($R['total']) . ")\n";
        if ($st['analyzed_files'] > 0) {
            $out .= "- **Analyzed Code:** " . $st['analyzed_files'] . " files, " . number_format($st['total_lines']) . " lines";
            if ($st['skipped_files']) $out .= " (" . count($st['skipped_files']) . " skipped due to size limit)";
            $out .= "\n";
        }
        if ($st['by_ext']) {
            $parts = array();
            $cnt = 0;
            foreach ($st['by_ext'] as $ek => $ev) {
                if ($cnt >= 10) { $parts[] = '...'; break; }
                $parts[] = "`." . ltrim($ek, '.') . "`: " . $ev['count'];
                $cnt++;
            }
            $out .= "- **Extensions:** " . implode(', ', $parts) . "\n";
        }
        if (!empty($R['git'])) {
            $g = $R['git'];
            $gLine = ($g['branch'] !== '' ? ('`' . $g['branch'] . '`') : 'unknown');
            if ($g['dirty_total'] > 0) $gLine .= ' (' . $g['dirty_total'] . ' uncommitted changes)';
            else $gLine .= ' (clean)';
            $out .= "- **Git:** " . $gLine . "\n";
        }
        $out .= "\n";
    }

    // Multi-Root Projects Summary
    if (!empty($R['projects']) && count($R['projects']) > 1) {
        $out .= "## Included Projects\n\n";
        foreach ($R['projects'] as $pr) {
            $ver = !empty($pr['meta']['Version']) ? (' v' . $pr['meta']['Version']) : (!empty($pr['meta']['OpenCart Version']) ? (' v' . $pr['meta']['OpenCart Version']) : '');
            $br  = (!empty($pr['git']['branch'])) ? (' [branch: `' . $pr['git']['branch'] . '`]'): '';
            $out .= "- **`" . $pr['alias'] . "/`** — " . $pr['type'] . $ver . $br . "\n";
            if (!empty($pr['meta'])) {
                $mParts = array();
                foreach ($pr['meta'] as $mk => $mv) {
                    if ($mk === 'Description' || $mk === 'Version' || $mk === 'OpenCart Version') continue;
                    $mParts[] = $mk . ': `' . $mv . '`';
                }
                if ($mParts) $out .= "  - Meta: " . implode(', ', $mParts) . "\n";
            }
            if (!empty($pr['signals'])) {
                $sParts = array();
                foreach ($pr['signals'] as $sk => $sv) {
                    if ($sv) $sParts[] = '`' . $sk . '`';
                }
                if ($sParts) {
                    $out .= "  - Signals: " . implode(', ', $sParts) . "\n";
                }
            }
        }
        $out .= "\n";
    }

    // Dirty Git Files
    if (!empty($R['git']['dirty']) && $o['detail'] !== 'compact') {
        $out .= "## Working Tree Changes\n\n";
        foreach ($R['git']['dirty'] as $df) {
            $out .= "- `" . $df . "`\n";
        }
        if ($R['git']['dirty_total'] > count($R['git']['dirty'])) {
            $out .= "- ... (" . ($R['git']['dirty_total'] - count($R['git']['dirty'])) . " more)\n";
        }
        $out .= "\n";
    }

    // Dependencies & Environment
    $deps = $R['deps'];
    if ($deps['composer'] || $deps['npm'] || $deps['env_keys']) {
        $out .= "## Dependencies & Environment\n\n";
        if ($deps['composer']) {
            if (!empty($deps['composer']['name'])) $out .= "- **Composer Package:** `" . $deps['composer']['name'] . "`\n";
            if (!empty($deps['composer']['psr-4'])) {
                $ps = array();
                foreach ($deps['composer']['psr-4'] as $ns => $dir) $ps[] = "`$ns` => `" . (is_array($dir) ? implode(', ', $dir) : $dir) . "`";
                $out .= "- **PSR-4 Autoload:** " . implode(', ', $ps) . "\n";
            }
            if (!empty($deps['composer']['require'])) {
                $rq = array();
                foreach ($deps['composer']['require'] as $pkg => $ver) $rq[] = "`$pkg` ($ver)";
                $out .= "- **Composer Require:** " . implode(', ', $rq) . "\n";
            }
            if (!empty($deps['composer']['require-dev']) && $o['detail'] !== 'compact') {
                $out .= "- **Composer Dev:** `" . implode('`, `', $deps['composer']['require-dev']) . "`\n";
            }
        }
        if ($deps['npm']) {
            if (!empty($deps['npm']['scripts'])) {
                $sc = array();
                foreach ($deps['npm']['scripts'] as $sk => $sv) $sc[] = "`$sk`";
                $out .= "- **NPM Scripts:** " . implode(', ', $sc) . "\n";
            }
            if (!empty($deps['npm']['dependencies'])) {
                $nd = array();
                foreach ($deps['npm']['dependencies'] as $pk => $pv) $nd[] = "`$pk` ($pv)";
                $out .= "- **NPM Dependencies:** " . implode(', ', $nd) . "\n";
            }
        }
        if ($deps['env_keys']) {
            $out .= "- **Env / Config Keys:** `" . implode('`, `', $deps['env_keys']) . "`\n";
        }
        $out .= "\n";
    }

    // Entry Points & API Surface
    $ep = $R['entry_points'];
    $hasEp = false;
    foreach ($ep as $arr) { if (!empty($arr)) { $hasEp = true; break; } }
    if ($hasEp || !empty($R['option_defs']) || !empty($R['meta_matrix'])) {
        $out .= "## Entry Points, Contracts & Data Surface\n\n";
        $epLabels = array(
            'rest_routes'  => 'REST Routes & Contracts',
            'routes'       => 'App Routes',
            'ajax'         => 'AJAX Endpoints',
            'shortcodes'   => 'Shortcodes',
            'cpts_tax'     => 'Post Types / Taxonomies / Blocks',
            'admin_ui'     => 'Admin Menus, Meta Boxes & Settings',
            'lifecycle'    => 'Lifecycle Hooks (Activation / Uninstall)',
            'security'     => 'Security Checks (Capabilities & Nonces)',
            'outbound'     => 'External HTTP / Network Calls',
            'queues'       => 'Queues, Cache & State Transitions',
            'cron'         => 'Scheduled Events (Cron)',
            'sql_tables'   => 'SQL Tables (Files & dbDelta)',
            'oc_events'    => 'OpenCart Events',
            'oc_ocmods'    => 'OpenCart OCMOD / vQmod Patches',
            'oc_db_tables' => 'OpenCart DB Tables (DB_PREFIX)',
        );
        foreach ($epLabels as $k => $lbl) {
            if (!empty($ep[$k])) {
                $out .= "### $lbl\n";
                foreach ($ep[$k] as $item) $out .= "- `$item`\n";
                $out .= "\n";
            }
        }

        if (!empty($R['option_defs'])) {
            $out .= "### Config Options & Defaults\n";
            foreach (array_slice($R['option_defs'], 0, 50, true) as $ok => $ov) {
                $out .= "- `$ok` = `$ov`\n";
            }
            $out .= "\n";
        }

        if (!empty($R['meta_matrix']) && $o['detail'] !== 'compact') {
            $out .= "### Meta Key Map (Write / Read)\n";
            $out .= "| Meta Key | Written In | Read In |\n|---|---|---|\n";
            foreach (array_slice($R['meta_matrix'], 0, 60, true) as $mk => $ops) {
                $wList = $ops['w'] ? ('`' . implode('`, `', array_keys($ops['w'])) . '`') : '—';
                $rList = $ops['r'] ? ('`' . implode('`, `', array_keys($ops['r'])) . '`') : '—';
                $out .= '| `' . $mk . '` | ' . $wList . ' | ' . $rList . " |\n";
            }
            $out .= "\n";
        }
    }

    // File Tree
    $out .= "## File Tree\n\n```\n" . $R['tree'] . "\n```\n\n";

    // Files Detail
    if ($R['files']) {
        $out .= "## Files Detail\n\n";
        foreach ($R['files'] as $f) {
            $a = $f['a'];
            if ($o['detail'] === 'compact' && !$f['skipped'] && $a) {
                $hasContent = false;
                if ($a['lang'] === 'php') {
                    $hasContent = !empty($a['classes']) || !empty($a['functions']) || !empty($a['hooks'])
                        || !empty($a['ajax']) || !empty($a['rest_routes']) || !empty($a['wp'])
                        || !empty($a['routes']) || !empty($a['consts']) || !empty($a['lifecycle'])
                        || !empty($a['security']) || !empty($a['outbound']) || !empty($a['queues']) || !empty($a['cron']);
                } elseif ($a['lang'] === 'js') {
                    $hasContent = !empty($a['exports']) || !empty($a['symbols']) || !empty($a['endpoints']) || !empty($a['wp_js']);
                } elseif ($a['lang'] === 'sql') {
                    $hasContent = !empty($a['tables']) || !empty($a['views']);
                } elseif ($a['lang'] === 'css') {
                    $hasContent = !empty($a['vars']);
                } elseif ($a['lang'] === 'twig' || $a['lang'] === 'tpl') {
                    $hasContent = !empty($a['includes']) || !empty($a['blocks']) || !empty($a['routes']) || !empty($a['vars']);
                } elseif ($a['lang'] === 'ocmod') {
                    $hasContent = !empty($a['targets']) || !empty($a['mod']);
                }
                if (!$hasContent) continue;
            }

            $out .= '### `' . $f['rel'] . '` (' . fs_size($f['size']) . ")\n";
            if ($f['skipped']) { $out .= "- Skipped analysis (file exceeds " . $o['max_kb'] . " KB)\n\n"; continue; }
            if (!$a) { $out .= "- Unreadable\n\n"; continue; }

            $out .= '- Lines: ' . $a['lines'] . "\n";

            if ($a['lang'] === 'php') {
                if (!empty($a['namespaces'])) $out .= '- Namespace: `' . implode('`, `', $a['namespaces']) . "`\n";
                if ($o['detail'] !== 'compact') {
                    foreach ($a['uses'] as $x) $out .= '- Use: `' . $x . "`\n";
                    foreach ($a['includes'] as $x) $out .= '- Includes: `' . $x . "`\n";
                    foreach ($a['guards'] as $x) $out .= '- Guard: `' . $x . "`\n";
                }
                if (!empty($a['consts'])) $out .= '- Constants: `' . implode('`, `', $a['consts']) . "`\n";
                foreach ($a['classes'] as $cn => $c) {
                    $attrS = !empty($c['attrs']) ? (implode(' ', $c['attrs']) . ' ') : '';
                    $docS  = ($c['doc'] !== '' && $o['detail'] !== 'compact') ? (' - ' . $c['doc']) : '';
                    $out .= '- ' . $attrS . ucfirst($c['kind']) . ' `' . $cn . '`' . ($c['ext'] !== '' ? ' ' . $c['ext'] : '') . ' (L' . $c['line'] . ')' . $docS . "\n";
                    if (!empty($c['traits'])) $out .= '  - uses traits: `' . implode('`, `', $c['traits']) . "`\n";
                    if (!empty($c['cases']))  $out .= '  - cases: `' . implode('`, `', $c['cases']) . "`\n";
                    foreach ($c['consts'] as $x)  $out .= '  - const `' . $x . "`\n";
                    foreach ($c['props'] as $x)   $out .= '  - prop `' . $x . "`\n";
                    foreach ($c['methods'] as $x) $out .= '  - `' . $x . "`\n";
                }
                foreach ($a['functions'] as $x)   $out .= '- Function `' . $x . "`\n";
                foreach ($a['rest_routes'] as $x) $out .= '- ' . $x . "\n";
                foreach ($a['routes'] as $x)      $out .= '- Route: `' . $x . "`\n";
                foreach ($a['ajax'] as $x)        $out .= '- AJAX: `' . $x . "`\n";
                foreach ($a['lifecycle'] as $x)   $out .= '- Lifecycle: `' . $x . "`\n";
                foreach ($a['security'] as $x)    $out .= '- Security: `' . $x . "`\n";
                foreach ($a['sec_signals'] as $x) $out .= '- Security Signals: `' . $x . "`\n";
                foreach ($a['outbound'] as $x)    $out .= '- Outbound HTTP: `' . $x . "`\n";
                foreach ($a['queues'] as $x)      $out .= '- Queue / State: `' . $x . "`\n";
                foreach ($a['cron'] as $x)        $out .= '- Cron: `' . $x . "`\n";
                foreach ($a['sql_tables'] as $x)  $out .= '- SQL Table: `' . $x . "`\n";
                foreach ($a['hooks'] as $x)       $out .= '- Hook: `' . $x . "`\n";
                if ($o['detail'] === 'deep') {
                    foreach ($a['removals'] as $x) $out .= '- Hook Removal: `' . $x . "`\n";
                }
                foreach ($a['wp'] as $x)          $out .= '- WP / Hook Reg: `' . $x . "`\n";
                foreach ($a['wp_data'] as $x)     $out .= '- WP Data: `' . $x . "`\n";
                if (!empty($a['oc_loads']))    $out .= '- OC Loads: `' . implode('`, `', $a['oc_loads']) . "`\n";
                foreach ($a['oc_events'] as $x) $out .= '- OC Event: `' . $x . "`\n";
                if (!empty($a['oc_tables']))   $out .= '- OC DB Tables: `' . implode('`, `', $a['oc_tables']) . "`\n";
                if (!empty($a['oc_settings']) && $o['detail'] !== 'compact') {
                    $out .= '- OC Config Keys: `' . implode('`, `', $a['oc_settings']) . "`\n";
                }
                if (!empty($a['oc_inputs']) && $o['detail'] !== 'compact') {
                    foreach ($a['oc_inputs'] as $x) $out .= '- OC Flow: `' . $x . "`\n";
                }
                if (!empty($a['oc_links']) && $o['detail'] === 'deep') {
                    $out .= '- OC Links: `' . implode('`, `', $a['oc_links']) . "`\n";
                }
                if ($o['detail'] !== 'compact') {
                    if (!empty($a['globals']))      $out .= '- Globals: `' . implode('`, `', $a['globals']) . "`\n";
                    if (!empty($a['superglobals'])) $out .= '- Superglobals: `' . implode('`, `', $a['superglobals']) . "`\n";
                    foreach ($a['tpl'] as $x)     $out .= '- Template / Assets: `' . $x . "`\n";
                    foreach ($a['throws'] as $x)  $out .= '- Exception: ' . $x . "\n";
                    foreach ($a['catches'] as $x) $out .= '- Exception: ' . $x . "\n";
                    foreach ($a['markers'] as $x) $out .= '- Marker: ' . $x . "\n";
                }
            } elseif ($a['lang'] === 'js') {
                if ($o['detail'] !== 'compact' && !empty($a['imports'])) {
                    $out .= '- Imports: `' . implode('`, `', array_slice($a['imports'], 0, 20)) . "`\n";
                }
                if (!empty($a['exports']))   $out .= '- Exports: `' . implode('`, `', $a['exports']) . "`\n";
                if (!empty($a['wp_js']))     $out .= '- WP JS Hooks / Blocks: `' . implode('`, `', $a['wp_js']) . "`\n";
                if (!empty($a['symbols']))   $out .= '- Symbols: `' . implode('`, `', $a['symbols']) . "`\n";
                if (!empty($a['endpoints'])) $out .= '- API Calls: `' . implode('`, `', $a['endpoints']) . "`\n";
                if ($o['detail'] !== 'compact') {
                    foreach ($a['markers'] as $x) $out .= '- Marker: ' . $x . "\n";
                }
            } elseif ($a['lang'] === 'sql') {
                foreach ($a['tables'] as $x) $out .= '- Table: `' . $x . "`\n";
                foreach ($a['views'] as $x)  $out .= '- View: `' . $x . "`\n";
                foreach ($a['alters'] as $x) $out .= '- Alter: `' . $x . "`\n";
            } elseif ($a['lang'] === 'css') {
                if (!empty($a['imports'])) $out .= '- Imports: `' . implode('`, `', $a['imports']) . "`\n";
                if (!empty($a['vars']))    $out .= '- CSS Vars: `' . implode('`, `', $a['vars']) . "`\n";
                if ($a['media_cnt'] > 0)   $out .= '- Media Queries: ' . $a['media_cnt'] . "\n";
            } elseif ($a['lang'] === 'twig') {
                if (!empty($a['includes'])) $out .= '- Twig Includes/Extends: `' . implode('`, `', $a['includes']) . "`\n";
                if (!empty($a['blocks']))   $out .= '- Twig Blocks/Macros: `' . implode('`, `', $a['blocks']) . "`\n";
                if (!empty($a['routes']))   $out .= '- Routes: `' . implode('`, `', $a['routes']) . "`\n";
                if (!empty($a['vars']) && $o['detail'] !== 'compact') $out .= '- Template Vars: `' . implode('`, `', $a['vars']) . "`\n";
            } elseif ($a['lang'] === 'tpl') {
                if (!empty($a['includes'])) $out .= '- Includes: `' . implode('`, `', $a['includes']) . "`\n";
                if (!empty($a['routes']))   $out .= '- Routes: `' . implode('`, `', $a['routes']) . "`\n";
                if (!empty($a['vars']) && $o['detail'] !== 'compact') $out .= '- Template Vars: `' . implode('`, `', $a['vars']) . "`\n";
            } elseif ($a['lang'] === 'ocmod') {
                if (!empty($a['mod'])) {
                    $mp = array();
                    foreach ($a['mod'] as $mk => $mv) $mp[] = $mk . '=' . $mv;
                    $out .= '- OCMOD Info: `' . implode(', ', $mp) . "`\n";
                }
                foreach ($a['targets'] as $x) $out .= '- Target File: `' . $x . "`\n";
            }

            $out .= "\n";
        }
    }

    // Call Graph
    if ($R['edges']) {
        $by = array();
        foreach ($R['edges'] as $e) $by[$e[0]][] = $e[1];
        $out .= "## Call Graph\n\n";
        foreach ($by as $a => $bs) $out .= '- `' . $a . '` -> `' . implode('`, `', $bs) . "`\n";
        $out .= "\n";
    }

    // Embedded Context Files
    if (!empty($R['embedded'])) {
        $out .= "## Key Reference Files\n\n";
        foreach ($R['embedded'] as $em) {
            $ext = strtolower(pathinfo($em['rel'], PATHINFO_EXTENSION));
            $out .= '### `' . $em['rel'] . '` (' . fs_size($em['size']) . ")\n\n";
            $out .= "```" . preg_replace('/[^a-z0-9]/', '', $ext) . "\n" . rtrim($em['content'], "\r\n") . "\n```\n\n";
        }
    }

    return $out;
}

function fs_json($R, $o) {
    $files = array();
    foreach ($R['files'] as $f) {
        $a = $f['a'];
        if (is_array($a)) {
            unset($a['calls'], $a['defined']); // Clean internal fields
        }
        $files[] = array(
            'path'     => $f['rel'],
            'size'     => $f['size'],
            'lang'     => $f['lang'],
            'skipped'  => $f['skipped'],
            'analysis' => $a,
        );
    }
    $d = array(
        'name' => $R['name'],
    );
    if (!empty($o['overview'])) {
        $d['type']    = $R['type'];
        $d['meta']    = $R['meta'];
        $d['signals'] = isset($R['signals']) ? $R['signals'] : array();
        $d['stats']   = $R['stats'];
        if (!empty($R['git'])) {
            $d['git'] = $R['git'];
        }
    }
    $d['dependencies'] = $R['deps'];
    $d['entry_points'] = $R['entry_points'];
    $d['option_defs']  = isset($R['option_defs']) ? $R['option_defs'] : array();
    $d['meta_matrix']  = isset($R['meta_matrix']) ? $R['meta_matrix'] : array();
    $d['tree']         = $R['tree'];
    $d['files']        = $files;
    $d['call_graph']   = $R['edges'];
    $d['embedded']     = $R['embedded'];
    $d['projects']     = $R['projects'];
    $fl = 0;
    foreach (array('JSON_UNESCAPED_UNICODE', 'JSON_UNESCAPED_SLASHES', 'JSON_PRETTY_PRINT', 'JSON_PARTIAL_OUTPUT_ON_ERROR') as $c) {
        if (defined($c)) $fl |= constant($c);
    }
    return json_encode($d, $fl);
}

function fs_build_mermaid_tree($R, $o) {
    $lines = array('graph LR', '  n0["' . fs_mermaid_esc($R['name'] . '/') . '"]');
    $id = 0;
    fs_mermaid_tree($R['kids'], $lines, $id, 'n0', $o['max_nodes']);
    return implode("\n", $lines);
}

function fs_build_mermaid_calls($R, $o) {
    if (!$R['edges']) return '';
    $cg = array('graph LR');
    $ids = array();
    $i = 0;
    foreach (array_slice($R['edges'], 0, $o['max_nodes']) as $e) {
        foreach ($e as $nm) {
            if (!isset($ids[$nm])) $ids[$nm] = 'c' . (++$i);
        }
        $cg[] = '  ' . $ids[$e[0]] . '["' . fs_mermaid_esc($e[0]) . '"] --> ' . $ids[$e[1]] . '["' . fs_mermaid_esc($e[1]) . '"]';
    }
    return implode("\n", $cg);
}

function fs_html($R, $o) {
    $treeM = fs_build_mermaid_tree($R, $o);
    $callM = fs_build_mermaid_calls($R, $o);
    $md    = fs_md($R, $o);
    $tok   = fs_est_tokens($md);

    $h = '<!doctype html><html lang="en"><head><meta charset="utf-8"><title>' . fs_h($R['name']) . ' — Structure Report</title>'
       . '<style>body{font-family:system-ui,-apple-system,sans-serif;max-width:1150px;margin:24px auto;padding:0 16px;color:#0f172a;background:#f8fafc}'
       . '.card{background:#fff;border:1px solid #e2e8f0;border-radius:10px;padding:16px 20px;margin-bottom:18px}'
       . 'pre{background:#0f172a;color:#e2e8f0;padding:14px;border-radius:8px;overflow:auto;font-size:13px;line-height:1.5}'
       . 'pre.mermaid{background:#fff;color:#0f172a;border:1px solid #e2e8f0}'
       . '.meta{color:#475569;font-size:14px}</style></head><body>'
       . '<div class="card"><h1>' . fs_h($R['name']) . '</h1>'
       . '<p class="meta">' . fs_h($R['type']) . ' &bull; ' . fs_size($R['total']) . ' &bull; '
       . (int)$R['stats']['total_files'] . ' files &bull; ~' . number_format($tok) . ' LLM tokens</p></div>'
       . '<div class="card"><h2>File Tree Diagram</h2><pre class="mermaid">' . fs_h($treeM) . '</pre></div>';
    if ($callM !== '') {
        $h .= '<div class="card"><h2>Call Graph Diagram</h2><pre class="mermaid">' . fs_h($callM) . '</pre></div>';
    }
    $h .= '<div class="card"><h2>Full Report</h2><pre>' . fs_h($md) . '</pre></div>'
        . '<script type="module">import m from "https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.esm.min.mjs";'
        . 'm.initialize({startOnLoad:true,maxTextSize:500000});</script></body></html>';
    return $h;
}

function fs_render($R, $o) {
    switch ($o['format']) {
        case 'json': return fs_json($R, $o);
        case 'html': return fs_html($R, $o);
        case 'txt':  return str_replace(array('```', '`', '**'), '', fs_md($R, $o));
        default:     return fs_md($R, $o);
    }
}

/* ============================ CLI Mode ============================ */

if (php_sapi_name() === 'cli') {
    $in = array('symbols' => 1, 'other' => 1, 'size' => 1, 'calls' => 1, 'gitignore' => 1, 'overview' => 1, 'detail' => 'standard');
    $paths = array();
    for ($i = 1; $i < $argc; $i++) {
        $a = $argv[$i];
        if ($a === '--help' || $a === '-h') {
            echo "Usage: php " . basename(__FILE__) . " /path/to/project [options]\n"
               . "  --format=md|txt|html|json       Output format (default: md)\n"
               . "  --preset=compact|standard|deep  Detail preset (default: standard)\n"
               . "  --ext=php,js,sql                Filter extensions\n"
               . "  --exclude=tests,*.min.js        Exclude names/globs\n"
               . "  --include-files=README.md       Embed key files in output\n"
               . "  --depth=0                       Max directory depth\n"
               . "  --max=512                       Max KB per file to analyze\n"
               . "  --ascii                         ASCII tree\n"
               . "  --prompt-header                 Prepend LLM prompt guide\n"
               . "  --no-overview                   Hide Overview section\n"
               . "  --no-symbols                    Disable PHP analysis\n"
               . "  --no-other                      Disable JS/TS/SQL/CSS analysis\n"
               . "  --no-size                       Hide file sizes\n"
               . "  --no-calls                      Disable call graph\n"
               . "  --no-gitignore                  Ignore .gitignore rules\n";
            exit(0);
        }
        elseif ($a === '--no-overview')     $in['overview'] = 0;
        elseif ($a === '--no-symbols')      $in['symbols'] = 0;
        elseif ($a === '--no-other')        $in['other'] = 0;
        elseif ($a === '--no-size')         $in['size'] = 0;
        elseif ($a === '--no-calls')        $in['calls'] = 0;
        elseif ($a === '--no-gitignore')    $in['gitignore'] = 0;
        elseif ($a === '--ascii')           $in['ascii'] = 1;
        elseif ($a === '--prompt-header')   $in['prompt_header'] = 1;
        elseif (strpos($a, '--format=') === 0)        $in['format'] = substr($a, 9);
        elseif (strpos($a, '--preset=') === 0)        $in['detail'] = substr($a, 9);
        elseif (strpos($a, '--ext=') === 0)           $in['ext'] = substr($a, 6);
        elseif (strpos($a, '--exclude=') === 0)       $in['exclude'] = substr($a, 10);
        elseif (strpos($a, '--include-files=') === 0) $in['include_files'] = substr($a, 16);
        elseif (strpos($a, '--depth=') === 0)         $in['depth'] = substr($a, 8);
        elseif (strpos($a, '--max=') === 0)           $in['max_kb'] = substr($a, 6);
        else $paths[] = $a;
    }
    if (!$paths) $paths[] = '.';
    $o = fs_opts($in, $CONFIG);
    $R = fs_report($paths, $o, $CONFIG);
    if ($R === false) {
        fwrite(STDERR, "Error: No valid directory paths found.\n");
        exit(1);
    }
    echo fs_render($R, $o);
    exit(0);
}

/* ============================ Web Security & Auth ============================ */

if ($CONFIG['local_only'] && !in_array(isset($_SERVER['REMOTE_ADDR']) ? $_SERVER['REMOTE_ADDR'] : '', array('127.0.0.1', '::1'), true)) {
    header('HTTP/1.1 403 Forbidden');
    exit('403 Forbidden (local_only enabled)');
}

session_start();
if (empty($_SESSION['fs_csrf'])) {
    if (function_exists('random_bytes')) $_SESSION['fs_csrf'] = bin2hex(random_bytes(16));
    elseif (function_exists('openssl_random_pseudo_bytes')) $_SESSION['fs_csrf'] = bin2hex(openssl_random_pseudo_bytes(16));
    else $_SESSION['fs_csrf'] = md5(uniqid(mt_rand(), true));
}
$csrfToken = $_SESSION['fs_csrf'];

function fs_check_password($input, $configured) {
    if (strpos($configured, '$2y$') === 0 || strpos($configured, '$2a$') === 0 || strpos($configured, '$argon2') === 0) {
        return function_exists('password_verify') ? password_verify($input, $configured) : false;
    }
    if (function_exists('hash_equals')) return hash_equals($configured, $input);
    return $configured === $input;
}

if ($CONFIG['password'] !== '') {
    if (isset($_GET['logout'])) {
        unset($_SESSION['fs_ok']);
        header('Location: ' . strtok($_SERVER['REQUEST_URI'], '?'));
        exit;
    }
    $loginErr = '';
    if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['pw'])) {
        if (fs_check_password((string)$_POST['pw'], $CONFIG['password'])) {
            $_SESSION['fs_ok'] = 1;
        } else {
            $loginErr = 'رمز عبور نادرست است.';
        }
    }
    if (empty($_SESSION['fs_ok'])) {
        ?><!doctype html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ورود | تحلیلگر ساختار کد</title>
        <style>body{font-family:Tahoma,system-ui,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}
        .box{background:#1e293b;padding:28px;border-radius:12px;width:320px;border:1px solid #334155}
        input{width:100%;box-sizing:border-box;padding:10px 12px;border-radius:8px;border:1px solid #475569;background:#0f172a;color:#f8fafc;margin:10px 0}
        button{width:100%;padding:10px;border:0;border-radius:8px;background:#3b82f6;color:#fff;font-weight:bold;cursor:pointer}
        .err{color:#f87171;font-size:13px;margin-top:8px}</style></head>
        <body><form class="box" method="post"><h3 style="margin-top:0">ورود به تحلیلگر ساختار</h3>
        <input type="password" name="pw" placeholder="رمز عبور" autofocus required>
        <button type="submit">ورود</button><?php if ($loginErr) echo '<div class="err">' . fs_h($loginErr) . '</div>'; ?></form></body></html><?php
        exit;
    }
}

/* ============================ Web Actions (AJAX & Download) ============================ */

$isPost = ($_SERVER['REQUEST_METHOD'] === 'POST') && (isset($_POST['folder_paths']) || isset($_POST['folder_path']));
$defaultPath = ($CONFIG['base_dir'] !== '' ? $CONFIG['base_dir'] : dirname(__FILE__));
$folderPaths = array();
if (!empty($_POST['ajax'])) {
    @ini_set('display_errors', '0');
    ob_start();
}
if ($isPost) {
    $rawInput = isset($_POST['folder_paths']) ? $_POST['folder_paths'] : $_POST['folder_path'];
    if (is_array($rawInput)) {
        foreach ($rawInput as $pItem) {
            $pItem = trim((string)$pItem);
            if ($pItem !== '') $folderPaths[] = $pItem;
        }
    } else {
        foreach (preg_split('/[\r\n|]+/', (string)$rawInput) as $pItem) {
            $pItem = trim($pItem);
            if ($pItem !== '') $folderPaths[] = $pItem;
        }
    }
}
if (!$folderPaths) $folderPaths = array($defaultPath);
$defaultIn = array('symbols' => 1, 'other' => 1, 'size' => 1, 'calls' => 1, 'gitignore' => 1, 'overview' => 1, 'detail' => 'standard', 'format' => 'md');
$o = fs_opts($isPost ? $_POST : $defaultIn, $CONFIG);

if ($isPost) {
    $reqToken = isset($_POST['csrf']) ? (string)$_POST['csrf'] : '';
    $csrfOk = function_exists('hash_equals') ? hash_equals($csrfToken, $reqToken) : ($csrfToken === $reqToken);

    if (!$csrfOk) {
        if (!empty($_POST['ajax'])) {
            if (ob_get_length()) ob_clean();
            header('Content-Type: application/json; charset=utf-8');
            echo json_encode(array('ok' => false, 'error' => 'نشست منقضی شده است. لطفاً صفحه را رفرش کنید.'));
            exit;
        }
        $error = 'نشست منقضی شده است. لطفاً دوباره تلاش کنید.';
    } else {
        $t0 = microtime(true);
        $R = fs_report($folderPaths, $o, $CONFIG);
        $elapsed = round((microtime(true) - $t0) * 1000);

        if ($R === false) {
            if (!empty($_POST['ajax'])) {
                if (ob_get_length()) ob_clean();
                header('Content-Type: application/json; charset=utf-8');
                echo json_encode(array('ok' => false, 'error' => 'مسیر پوشه نامعتبر است یا خارج از محدوده مجاز (base_dir) قرار دارد.'));
                exit;
            }
            $error = 'مسیر پوشه نامعتبر است.';
        } else {
            $output = fs_render($R, $o);

            if (isset($_POST['download'])) {
                $types = array('md' => 'text/markdown', 'txt' => 'text/plain', 'html' => 'text/html', 'json' => 'application/json');
                $safeName = preg_replace('/[^A-Za-z0-9_\-]/', '-', $R['name']);
                header('Content-Type: ' . $types[$o['format']] . '; charset=utf-8');
                header('Content-Disposition: attachment; filename="' . $safeName . '-structure.' . $o['format'] . '"');
                echo $output;
                exit;
            }

            if (!empty($_POST['ajax'])) {
                if (ob_get_length()) ob_clean();
                header('Content-Type: application/json; charset=utf-8');
                $tok = fs_est_tokens($output);
                $payload = array(
                    'ok'             => true,
                    'elapsed_ms'     => $elapsed,
                    'project_name'   => $R['name'],
                    'project_type'   => $R['type'],
                    'output'         => $output,
                    'output_bytes'   => strlen($output),
                    'output_size'    => fs_size(strlen($output)),
                    'token_estimate' => $tok,
                    'stats'          => $R['stats'],
                    'entry_points'   => $R['entry_points'],
                    'mermaid_tree'   => fs_build_mermaid_tree($R, $o),
                    'mermaid_calls'  => fs_build_mermaid_calls($R, $o),
                    'tree_nodes'     => fs_compact_tree_nodes($R['kids'], 4),
                );
                $fl = 0;
                foreach (array('JSON_UNESCAPED_UNICODE', 'JSON_UNESCAPED_SLASHES', 'JSON_PARTIAL_OUTPUT_ON_ERROR') as $c) {
                    if (defined($c)) $fl |= constant($c);
                }
                echo json_encode($payload, $fl);
                exit;
            }
        }
    }
}

$output = isset($output) ? $output : '';
$error  = isset($error) ? $error : '';
function fs_ck($v) { return $v ? ' checked' : ''; }
function fs_pv($k) { return isset($_POST[$k]) ? fs_h($_POST[$k]) : ''; }
?><!DOCTYPE html>
<html lang="fa" dir="rtl">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<link rel="stylesheet" href="https://cdn.jsdelivr.net/gh/rastikerdar/vazirmatn@v33.003/Vazirmatn-font-face.css">
<title>تحلیلگر ساختار پروژه برای LLM</title>
<style>
:root {
    --bg: #f1f5f9;
    --panel: #ffffff;
    --panel-alt: #f8fafc;
    --border: #e2e8f0;
    --text: #0f172a;
    --muted: #64748b;
    --primary: #2563eb;
    --primary-hover: #1d4ed8;
    --code-bg: #0f172a;
    --code-text: #e2e8f0;
    --ok: #16a34a;
    --warn: #d97706;
    --danger: #dc2626;
    --radius: 10px;
}
[data-theme="dark"] {
    --bg: #0b1120;
    --panel: #111827;
    --panel-alt: #1e293b;
    --border: #334155;
    --text: #f1f5f9;
    --muted: #94a3b8;
    --primary: #3b82f6;
    --primary-hover: #2563eb;
    --code-bg: #020617;
    --code-text: #e2e8f0;
}
* { box-sizing: border-box; }
body {
    margin: 0;
    font-family: Vazirmatn, Tahoma, system-ui, -apple-system, sans-serif;
    background: var(--bg);
    color: var(--text);
    font-size: 13.5px;
    line-height: 1.6;
}
header {
    background: var(--panel);
    border-bottom: 1px solid var(--border);
    padding: 12px 20px;
    display: flex;
    align-items: center;
    justify-content: space-between;
    gap: 12px;
    position: sticky;
    top: 0;
    z-index: 20;
}
.brand { display: flex; align-items: center; gap: 10px; font-weight: 700; font-size: 15px; }
.badge-ver { font-size: 11px; background: var(--panel-alt); border: 1px solid var(--border); padding: 2px 8px; border-radius: 99px; color: var(--muted); font-weight: 500; }
.header-actions { display: flex; align-items: center; gap: 8px; }
.layout {
    display: grid;
    grid-template-columns: 350px 1fr;
    gap: 16px;
    padding: 16px 20px;
    max-width: 1650px;
    margin: 0 auto;
    align-items: start;
}
@media (max-width: 980px) {
    .layout { grid-template-columns: 1fr; }
}
.card {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 16px;
}
.sidebar { position: sticky; top: 68px; max-height: calc(100vh - 86px); overflow-y: auto; }
@media (max-width: 980px) { .sidebar { position: static; max-height: none; } }

.section-title {
    font-size: 12px;
    font-weight: 700;
    color: var(--muted);
    margin: 14px 0 8px;
    padding-bottom: 4px;
    border-bottom: 1px solid var(--border);
}
.section-title:first-child { margin-top: 0; }

.field { margin-bottom: 10px; }
.field label { display: block; font-size: 12px; color: var(--muted); margin-bottom: 4px; }
input[type="text"], input[type="number"], select {
    width: 100%;
    padding: 8px 10px;
    border: 1px solid var(--border);
    border-radius: 7px;
    background: var(--panel-alt);
    color: var(--text);
    font-family: inherit;
    font-size: 13px;
}
input.ltr { direction: ltr; text-align: left; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12.5px; }
.row-2 { display: grid; grid-template-columns: 1fr 1fr; gap: 8px; }

.presets { display: grid; grid-template-columns: 1fr 1fr; gap: 6px; margin-bottom: 12px; }
.preset-btn {
    border: 1px solid var(--border);
    background: var(--panel-alt);
    color: var(--text);
    padding: 7px 8px;
    border-radius: 7px;
    cursor: pointer;
    font-size: 12px;
    font-family: inherit;
    transition: all .15s;
}
.preset-btn:hover { border-color: var(--primary); color: var(--primary); }

.checks { display: grid; grid-template-columns: 1fr 1fr; gap: 6px 8px; }
.chk { display: flex; align-items: center; gap: 6px; font-size: 12.5px; cursor: pointer; user-select: none; }
.chk input { margin: 0; cursor: pointer; accent-color: var(--primary); }

.btn {
    display: inline-flex;
    align-items: center;
    justify-content: center;
    gap: 6px;
    padding: 9px 14px;
    border-radius: 8px;
    border: 1px solid var(--border);
    background: var(--panel-alt);
    color: var(--text);
    cursor: pointer;
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
    transition: all .15s;
}
.btn:hover { border-color: var(--primary); }
.btn-primary { background: var(--primary); border-color: var(--primary); color: #fff; }
.btn-primary:hover { background: var(--primary-hover); border-color: var(--primary-hover); }
.btn-sm { padding: 6px 10px; font-size: 12px; }
.actions-row { display: grid; grid-template-columns: 1fr auto; gap: 8px; margin-top: 14px; }

/* Stats bar */
.stats-bar {
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(145px, 1fr));
    gap: 10px;
    margin-bottom: 14px;
}
.stat-box {
    background: var(--panel);
    border: 1px solid var(--border);
    border-radius: var(--radius);
    padding: 10px 14px;
}
.stat-label { font-size: 11.5px; color: var(--muted); }
.stat-val { font-size: 17px; font-weight: 700; margin-top: 2px; text-align: right; }
.tok-ok { color: var(--ok); }
.tok-warn { color: var(--warn); }
.tok-danger { color: var(--danger); }

/* Tabs */
.tabs {
    display: flex;
    align-items: center;
    justify-content: space-between;
    flex-wrap: wrap;
    gap: 8px;
    border-bottom: 1px solid var(--border);
    padding-bottom: 10px;
    margin-bottom: 12px;
}
.tab-list { display: flex; gap: 6px; flex-wrap: wrap; }
.tab-btn {
    padding: 7px 12px;
    border: 1px solid transparent;
    background: transparent;
    color: var(--muted);
    border-radius: 7px;
    cursor: pointer;
    font-family: inherit;
    font-size: 13px;
    font-weight: 600;
}
.tab-btn.active { background: var(--panel-alt); border-color: var(--border); color: var(--primary); }
.tab-pane { display: none; }
.tab-pane.active { display: block; }

textarea#output {
    width: 100%;
    height: 62vh;
    min-height: 420px;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 14px;
    background: var(--code-bg);
    color: var(--code-text);
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12.5px;
    line-height: 1.55;
    direction: ltr;
    text-align: left;
    resize: vertical;
    white-space: pre;
    overflow: auto;
}
textarea#output.wrap { white-space: pre-wrap; word-break: break-word; }

.alert-err {
    background: rgba(220, 38, 38, .12);
    border: 1px solid rgba(220, 38, 38, .4);
    color: #ef4444;
    padding: 10px 14px;
    border-radius: 8px;
    margin-bottom: 12px;
    display: none;
}
.alert-err.show { display: block; }

/* Interactive Tree Filter */
.tree-box {
    max-height: 55vh;
    overflow: auto;
    direction: ltr;
    text-align: left;
    font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
    font-size: 12.5px;
    background: var(--panel-alt);
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 12px;
}
.tree-node { padding: 2px 0; }
.tree-node label { display: inline-flex; align-items: center; gap: 6px; cursor: pointer; }
.tree-children { margin-left: 20px; border-left: 1px dashed var(--border); padding-left: 10px; }
.tree-meta { color: var(--muted); font-size: 11px; }

/* Diagnostics */
.diag-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 14px; }
@media (max-width: 760px) { .diag-grid { grid-template-columns: 1fr; } }
table.tbl { width: 100%; border-collapse: collapse; font-size: 12.5px; }
table.tbl th, table.tbl td { padding: 7px 8px; border-bottom: 1px solid var(--border); text-align: right; }
table.tbl th { color: var(--muted); font-weight: 600; font-size: 12px; }
table.tbl td.ltr { direction: ltr; text-align: left; font-family: monospace; }

.mermaid-wrap {
    background: #fff;
    color: #0f172a;
    border: 1px solid var(--border);
    border-radius: 8px;
    padding: 16px;
    overflow: auto;
    min-height: 200px;
    direction: ltr;
}

/* Spinner & Toast */
.spinner {
    width: 14px; height: 14px;
    border: 2px solid rgba(255,255,255,.4);
    border-top-color: #fff;
    border-radius: 50%;
    animation: spin .7s linear infinite;
    display: none;
}
.loading .spinner { display: inline-block; }
@keyframes spin { to { transform: rotate(360deg); } }

.toast {
    position: fixed;
    bottom: 20px;
    left: 20px;
    background: #0f172a;
    color: #f8fafc;
    border: 1px solid #334155;
    padding: 10px 16px;
    border-radius: 8px;
    font-size: 13px;
    opacity: 0;
    transform: translateY(10px);
    transition: all .2s;
    pointer-events: none;
    z-index: 99;
}
.toast.show { opacity: 1; transform: translateY(0); }
.empty-hint { color: var(--muted); text-align: center; padding: 36px 12px; }
</style>
</head>
<body>
<header>
    <div class="brand">
        <span>تحلیلگر ساختار پروژه برای LLM</span>
        <span class="badge-ver">v2.0 &bull; PHP 5.6–8.x</span>
    </div>
    <div class="header-actions">
        <button type="button" class="btn btn-sm" id="themeToggle" onclick="toggleTheme()">تغییر تم</button>
        <?php if ($CONFIG['password'] !== ''): ?>
            <a href="?logout=1" class="btn btn-sm" style="text-decoration:none">خروج</a>
        <?php endif; ?>
    </div>
</header>

<div class="layout">
    <!-- Sidebar Form -->
    <aside class="card sidebar">
        <form id="analyzerForm" method="post">
            <input type="hidden" name="csrf" value="<?php echo fs_h($csrfToken); ?>">
            <input type="hidden" name="exclude_paths" id="excludePathsInput" value="">

            <div class="section-title">پریست‌های سریع (Presets)</div>
            <div class="presets">
                <button type="button" class="preset-btn" onclick="applyPreset('llm_compact')">مخصوص LLM (فشرده)</button>
                <button type="button" class="preset-btn" onclick="applyPreset('full_dev')">تحلیل کامل پروژه</button>
                <button type="button" class="preset-btn" onclick="applyPreset('wp')">مخصوص وردپرس</button>
                <button type="button" class="preset-btn" onclick="applyPreset('opencart')">OpenCart 2/3/4</button>
                <button type="button" class="preset-btn" onclick="applyPreset('tree_only')">فقط درخت فایل</button>
            </div>

            <div class="section-title">Project Paths (Single or Multiple)</div>
            <div id="pathsList">
                <?php foreach ($folderPaths as $fp): ?>
                <div class="field path-row" style="display:flex;gap:6px;align-items:center">
                    <input class="ltr path-input" type="text" name="folder_paths[]" value="<?php echo fs_h($fp); ?>" placeholder="/var/www/opencart" required>
                    <button type="button" class="btn btn-sm" onclick="removePathRow(this)" title="Remove path">&times;</button>
                </div>
                <?php endforeach; ?>
            </div>
            <div class="field">
                <button type="button" class="btn btn-sm" style="width:100%" onclick="addPathRow('')">+ Add Another Path</button>
            </div>
            <div class="field" id="recentWrap" style="display:none">
                <label for="recentPaths">Recent Paths</label>
                <select id="recentPaths" class="ltr" onchange="if(this.value){addOrFillPath(this.value);this.value='';}"></select>
            </div>

            <div class="section-title">فرمت و سطح جزئیات</div>
            <div class="row-2">
                <div class="field">
                    <label for="formatSel">فرمت خروجی</label>
                    <select id="formatSel" name="format">
                        <option value="md"<?php if ($o['format'] === 'md') echo ' selected'; ?>>Markdown</option>
                        <option value="json"<?php if ($o['format'] === 'json') echo ' selected'; ?>>JSON</option>
                        <option value="txt"<?php if ($o['format'] === 'txt') echo ' selected'; ?>>Plain Text</option>
                        <option value="html"<?php if ($o['format'] === 'html') echo ' selected'; ?>>HTML (Mermaid)</option>
                    </select>
                </div>
                <div class="field">
                    <label for="detailSel">سطح جزئیات LLM</label>
                    <select id="detailSel" name="detail">
                        <option value="compact"<?php if ($o['detail'] === 'compact') echo ' selected'; ?>>Compact (کم‌توکن)</option>
                        <option value="standard"<?php if ($o['detail'] === 'standard') echo ' selected'; ?>>Standard (متعادل)</option>
                        <option value="deep"<?php if ($o['detail'] === 'deep') echo ' selected'; ?>>Deep (جامع)</option>
                    </select>
                </div>
            </div>

            <div class="section-title">فیلترها</div>
            <div class="field">
                <label for="extIn">پسوندهای مجاز (خالی = همه)</label>
                <input class="ltr" id="extIn" type="text" name="ext" placeholder="php,js,ts,sql" value="<?php echo fs_pv('ext'); ?>">
            </div>
            <div class="field">
                <label for="excludeIn">حذف نام یا الگو (پشتیبانی از *)</label>
                <input class="ltr" id="excludeIn" type="text" name="exclude" placeholder="tests,docs,*.min.js" value="<?php echo fs_pv('exclude'); ?>">
            </div>
            <div class="row-2">
                <div class="field">
                    <label for="depthIn">حداکثر عمق (0=نامحدود)</label>
                    <input class="ltr" id="depthIn" type="number" name="depth" min="0" value="<?php echo (int)$o['depth']; ?>">
                </div>
                <div class="field">
                    <label for="maxKbIn">سقف حجم تحلیل (KB)</label>
                    <input class="ltr" id="maxKbIn" type="number" name="max_kb" min="1" value="<?php echo (int)$o['max_kb']; ?>">
                </div>
            </div>

            <div class="section-title">گنجاندن فایل‌های مرجع (Context Injection)</div>
            <div class="field">
                <label for="incFilesIn">مسیر نسبی فایل‌ها (با کاما جدا کنید)</label>
                <input class="ltr" id="incFilesIn" type="text" name="include_files" placeholder="README.md,composer.json" value="<?php echo fs_pv('include_files'); ?>">
            </div>

            <div class="section-title">گزینه‌های تحلیل</div>
            <div class="checks">
                <label class="chk"><input type="checkbox" id="ckSymbols" name="symbols" value="1"<?php echo fs_ck($o['symbols']); ?>> تحلیل PHP</label>
                <label class="chk"><input type="checkbox" id="ckOther" name="other" value="1"<?php echo fs_ck($o['other']); ?>> تحلیل JS/SQL/CSS</label>
                <label class="chk"><input type="checkbox" id="ckCalls" name="calls" value="1"<?php echo fs_ck($o['calls']); ?>> Call Graph</label>
                <label class="chk"><input type="checkbox" id="ckGit" name="gitignore" value="1"<?php echo fs_ck($o['gitignore']); ?>> اعمال .gitignore</label>
                <label class="chk"><input type="checkbox" id="ckSize" name="size" value="1"<?php echo fs_ck($o['size']); ?>> نمایش حجم</label>
                <label class="chk"><input type="checkbox" id="ckPrompt" name="prompt_header" value="1"<?php echo fs_ck($o['prompt_header']); ?>> هدر راهنمای LLM</label>
                <label class="chk"><input type="checkbox" id="ckAscii" name="ascii" value="1"<?php echo fs_ck($o['ascii']); ?>> درخت ASCII</label>
                <label class="chk"><input type="checkbox" id="ckOverview" name="overview" value="1"<?php echo fs_ck($o['overview']); ?>> Show Overview</label>
            </div>

            <div class="actions-row">
                <button type="submit" class="btn btn-primary" id="btnGenerate">
                    <span class="spinner"></span>
                    <span>تولید گزارش</span>
                </button>
                <button type="submit" class="btn" name="download" value="1" onclick="isDownloadSubmit=true">دانلود</button>
            </div>
        </form>
    </aside>

    <!-- Main Workspace -->
    <main>
        <div id="errBox" class="alert-err<?php echo $error !== '' ? ' show' : ''; ?>"><?php echo fs_h($error); ?></div>

        <!-- Live Stats Bar -->
        <div class="stats-bar">
            <div class="stat-box">
                <div class="stat-label">تخمین توکن LLM</div>
                <div class="stat-val" id="stTokens">—</div>
            </div>
            <div class="stat-box">
                <div class="stat-label">فایل‌ها / پوشه‌ها</div>
                <div class="stat-val" id="stFiles">—</div>
            </div>
            <div class="stat-box">
                <div class="stat-label">خطوط تحلیل‌شده</div>
                <div class="stat-val" id="stLines">—</div>
            </div>
            <div class="stat-box">
                <div class="stat-label">حجم خروجی / زمان</div>
                <div class="stat-val" id="stOut">—</div>
            </div>
        </div>

        <div class="card">
            <div class="tabs">
                <div class="tab-list">
                    <button type="button" class="tab-btn active" data-tab="tabOutput" onclick="switchTab('tabOutput', this)">خروجی (Raw)</button>
                    <button type="button" class="tab-btn" data-tab="tabTree" onclick="switchTab('tabTree', this)">فیلتر درختی</button>
                    <button type="button" class="tab-btn" data-tab="tabMermaid" onclick="switchTab('tabMermaid', this)">نمودارها (Mermaid)</button>
                    <button type="button" class="tab-btn" data-tab="tabDiag" onclick="switchTab('tabDiag', this)">آمار و هشدارها</button>
                </div>
                <div style="display:flex;gap:6px">
                    <button type="button" class="btn btn-sm" onclick="toggleWrap()">شکستن خطوط</button>
                    <button type="button" class="btn btn-sm btn-primary" onclick="copyOutput()">کپی خروجی</button>
                </div>
            </div>

            <!-- Tab 1: Raw Output -->
            <div id="tabOutput" class="tab-pane active">
                <textarea id="output" readonly placeholder="روی «تولید گزارش» کلیک کنید تا ساختار پروژه برای ارسال به مدل زبانی ساخته شود..."><?php echo fs_h($output); ?></textarea>
            </div>

            <!-- Tab 2: Interactive Tree Filter -->
            <div id="tabTree" class="tab-pane">
                <div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px;flex-wrap:wrap;gap:8px">
                    <span style="color:var(--muted);font-size:12.5px">تیک پوشه‌ها یا فایل‌های اضافی را بردارید و گزارش را دوباره تولید کنید تا توکن کمتری مصرف شود.</span>
                    <div style="display:flex;gap:6px">
                        <button type="button" class="btn btn-sm" onclick="resetTreeExcludes()">بازگردانی همه</button>
                        <button type="button" class="btn btn-sm btn-primary" onclick="applyTreeAndRun()">بازتولید با فیلتر انتخابی</button>
                    </div>
                </div>
                <div id="treeFilterBox" class="tree-box"><div class="empty-hint">ابتدا یک بار گزارش را تولید کنید.</div></div>
            </div>

            <!-- Tab 3: Mermaid Diagrams -->
            <div id="tabMermaid" class="tab-pane">
                <div id="mermaidContainer"><div class="empty-hint">ابتدا گزارش را تولید کنید تا نمودار درخت فایل و Call Graph نمایش داده شود.</div></div>
            </div>

            <!-- Tab 4: Diagnostics & Warnings -->
            <div id="tabDiag" class="tab-pane">
                <div id="diagContainer"><div class="empty-hint">پس از تحلیل پروژه، تفکیک پسوندها، حجیم‌ترین فایل‌ها و فایل‌های ردشده اینجا نمایش داده می‌شوند.</div></div>
            </div>
        </div>
    </main>
</div>

<div id="toast" class="toast"></div>

<script>
var isDownloadSubmit = false;
var lastData = null;
var mermaidLoaded = false;
var mermaidRendered = false;
var excludedSet = {};

// Reset tree excludes whenever project paths are edited
document.getElementById('pathsList').addEventListener('input', function(e) {
    if (e.target && e.target.classList.contains('path-input')) {
        excludedSet = {};
        document.getElementById('excludePathsInput').value = '';
    }
});

// Theme persistence
(function initTheme() {
    var saved = localStorage.getItem('fs_theme') || 'dark';
    document.documentElement.setAttribute('data-theme', saved);
    loadRecentPaths();
})();

function toggleTheme() {
    var cur = document.documentElement.getAttribute('data-theme');
    var next = (cur === 'dark') ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    localStorage.setItem('fs_theme', next);
}

function showToast(msg) {
    var el = document.getElementById('toast');
    el.textContent = msg;
    el.classList.add('show');
    clearTimeout(window._toastTimer);
    window._toastTimer = setTimeout(function() { el.classList.remove('show'); }, 2400);
}

function saveRecentPath(p) {
    if (!p) return;
    var list = [];
    try { list = JSON.parse(localStorage.getItem('fs_recent') || '[]'); } catch (e) {}
    list = list.filter(function(x) { return x !== p; });
    list.unshift(p);
    if (list.length > 8) list = list.slice(0, 8);
    localStorage.setItem('fs_recent', JSON.stringify(list));
    loadRecentPaths();
}

function loadRecentPaths() {
    var list = [];
    try { list = JSON.parse(localStorage.getItem('fs_recent') || '[]'); } catch (e) {}
    var wrap = document.getElementById('recentWrap');
    var sel = document.getElementById('recentPaths');
    if (!list.length) { wrap.style.display = 'none'; return; }
    wrap.style.display = 'block';
    sel.innerHTML = '<option value="">-- انتخاب از مسیرهای اخیر --</option>';
    list.forEach(function(p) {
        var opt = document.createElement('option');
        opt.value = p;
        opt.textContent = p;
        sel.appendChild(opt);
    });
}

/**
 * Add a new project path input row.
 */
function addPathRow(val) {
    var list = document.getElementById('pathsList');
    var row = document.createElement('div');
    row.className = 'field path-row';
    row.style.cssText = 'display:flex;gap:6px;align-items:center';
    row.innerHTML = '<input class="ltr path-input" type="text" name="folder_paths[]" placeholder="/var/www/project" required>'
                  + '<button type="button" class="btn btn-sm" onclick="removePathRow(this)" title="Remove path">&times;</button>';
    row.querySelector('input').value = val || '';
    list.appendChild(row);
}

/**
 * Remove a path row while keeping at least one input.
 */
function removePathRow(btn) {
    var rows = document.querySelectorAll('#pathsList .path-row');
    if (rows.length <= 1) {
        rows[0].querySelector('input').value = '';
        return;
    }
    btn.closest('.path-row').remove();
}

/**
 * Fill the first empty path input or append a new row from recent paths.
 */
function addOrFillPath(val) {
    var inputs = document.querySelectorAll('#pathsList .path-input');
    for (var i = 0; i < inputs.length; i++) {
        if (inputs[i].value.trim() === val) return;
        if (inputs[i].value.trim() === '') {
            inputs[i].value = val;
            return;
        }
    }
    addPathRow(val);
}

function applyPreset(name) {
    var fmt = document.getElementById('formatSel');
    var det = document.getElementById('detailSel');
    var ext = document.getElementById('extIn');
    var sym = document.getElementById('ckSymbols');
    var oth = document.getElementById('ckOther');
    var cal = document.getElementById('ckCalls');
    var git = document.getElementById('ckGit');
    var siz = document.getElementById('ckSize');
    var prm = document.getElementById('ckPrompt');
    var ovr = document.getElementById('ckOverview');

    if (name === 'llm_compact') {
        fmt.value = 'md'; det.value = 'compact'; ext.value = '';
        sym.checked = true; oth.checked = true; cal.checked = false; git.checked = true; siz.checked = false; prm.checked = true; ovr.checked = true;
    } else if (name === 'full_dev') {
        fmt.value = 'md'; det.value = 'deep'; ext.value = '';
        sym.checked = true; oth.checked = true; cal.checked = true; git.checked = true; siz.checked = true; prm.checked = true; ovr.checked = true;
    } else if (name === 'wp') {
        fmt.value = 'md'; det.value = 'standard'; ext.value = 'php,js,css,scss,sql';
        sym.checked = true; oth.checked = true; cal.checked = true; git.checked = true; siz.checked = true; prm.checked = true; ovr.checked = true;
    } else if (name === 'tree_only') {
        fmt.value = 'md'; det.value = 'compact'; ext.value = '';
        sym.checked = false; oth.checked = false; cal.checked = false; git.checked = true; siz.checked = true; prm.checked = false; ovr.checked = false;
    } else if (name === 'opencart') {
        fmt.value = 'md';
        det.value = 'standard';
        ext.value = 'php,twig,tpl,xml,js,sql,json';
        document.getElementById('excludeIn').value = 'image,install,storage,system/storage,vqmod/vqcache,config.php,admin/config.php';
        sym.checked = true; oth.checked = true; cal.checked = true; git.checked = true; siz.checked = true; prm.checked = true; ovr.checked = true;
    }
    showToast('Preset applied.');
}

function switchTab(id, btn) {
    document.querySelectorAll('.tab-pane').forEach(function(p) { p.classList.remove('active'); });
    document.querySelectorAll('.tab-btn').forEach(function(b) { b.classList.remove('active'); });
    document.getElementById(id).classList.add('active');
    btn.classList.add('active');
    if (id === 'tabMermaid' && lastData && !mermaidRendered) {
        renderMermaidDiagrams();
    }
}

function toggleWrap() {
    document.getElementById('output').classList.toggle('wrap');
}

function copyOutput() {
    var val = document.getElementById('output').value;
    if (!val) { showToast('خروجی خالی است.'); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
        navigator.clipboard.writeText(val).then(function() {
            showToast('خروجی با موفقیت کپی شد!');
        }).catch(function() { fallbackCopy(); });
    } else {
        fallbackCopy();
    }
}
function fallbackCopy() {
    var t = document.getElementById('output');
    t.select();
    t.setSelectionRange(0, 99999999);
    document.execCommand('copy');
    showToast('خروجی کپی شد!');
}

function escHtml(s) {
    return String(s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
}

function fmtBytes(b) {
    var u = ['B', 'KB', 'MB', 'GB'];
    var i = 0;
    while (b >= 1024 && i < u.length - 1) { b /= 1024; i++; }
    return (i ? b.toFixed(1) : b) + ' ' + u[i];
}

function renderInteractiveTree(nodes) {
    if (!nodes || !nodes.length) return '<div class="empty-hint">موردی یافت نشد.</div>';
    function build(list) {
        var html = '';
        list.forEach(function(n) {
            var checked = !excludedSet[n.rel] ? ' checked' : '';
            html += '<div class="tree-node"><label>';
            html += '<input type="checkbox" data-rel="' + escHtml(n.rel) + '"' + checked + ' onchange="onTreeCheck(this)">';
            html += '<span>' + (n.d ? '📁 ' : '📄 ') + escHtml(n.n) + (n.d ? '/' : '') + '</span>';
            html += '<span class="tree-meta">(' + fmtBytes(n.s) + ')</span>';
            html += '</label>';
            if (n.kids && n.kids.length) {
                html += '<div class="tree-children">' + build(n.kids) + '</div>';
            }
            html += '</div>';
        });
        return html;
    }
    return build(nodes);
}

function onTreeCheck(el) {
    var rel = el.getAttribute('data-rel');
    if (el.checked) delete excludedSet[rel];
    else excludedSet[rel] = true;
}

function resetTreeExcludes() {
    excludedSet = {};
    document.getElementById('excludePathsInput').value = '';
    if (lastData) {
        document.getElementById('treeFilterBox').innerHTML = renderInteractiveTree(lastData.tree_nodes);
    }
    showToast('فیلتر درختی بازنشانی شد.');
}

function applyTreeAndRun() {
    document.getElementById('excludePathsInput').value = Object.keys(excludedSet).join(',');
    runAnalysis();
}

function renderDiagnostics(data) {
    var st = data.stats || {};
    var html = '<div class="diag-grid">';

    // Extension breakdown
    html += '<div><h4 style="margin:0 0 8px">تفکیک فایل‌ها بر اساس پسوند</h4><table class="tbl"><thead><tr><th>پسوند</th><th>تعداد</th><th>حجم</th></tr></thead><tbody>';
    var byExt = st.by_ext || {};
    var extKeys = Object.keys(byExt);
    if (!extKeys.length) {
        html += '<tr><td colspan="3" style="color:var(--muted)">موردی نیست</td></tr>';
    } else {
        extKeys.slice(0, 15).forEach(function(k) {
            html += '<tr><td class="ltr">.' + escHtml(k) + '</td><td>' + byExt[k].count + '</td><td class="ltr">' + fmtBytes(byExt[k].size) + '</td></tr>';
        });
    }
    html += '</tbody></table></div>';

    // Largest files
    html += '<div><h4 style="margin:0 0 8px">حجیم‌ترین فایل‌ها (کاندید Exclude)</h4><table class="tbl"><thead><tr><th>مسیر فایل</th><th>حجم</th></tr></thead><tbody>';
    var largest = st.largest || [];
    if (!largest.length) {
        html += '<tr><td colspan="2" style="color:var(--muted)">موردی نیست</td></tr>';
    } else {
        largest.forEach(function(f) {
            html += '<tr><td class="ltr">' + escHtml(f.rel) + '</td><td class="ltr">' + fmtBytes(f.size) + '</td></tr>';
        });
    }
    html += '</tbody></table></div>';
    html += '</div>';

    // Skipped files
    var skipped = st.skipped_files || [];
    html += '<div style="margin-top:16px"><h4 style="margin:0 0 8px">فایل‌های ردشده از تحلیل (' + skipped.length + ')</h4>';
    if (!skipped.length) {
        html += '<p style="color:var(--muted);margin:0">هیچ فایلی به دلیل حجم زیاد رد نشده است.</p>';
    } else {
        html += '<table class="tbl"><thead><tr><th>مسیر</th><th>حجم</th><th>علت</th></tr></thead><tbody>';
        skipped.forEach(function(f) {
            html += '<tr><td class="ltr">' + escHtml(f.rel) + '</td><td class="ltr">' + fmtBytes(f.size) + '</td><td>' + escHtml(f.reason) + '</td></tr>';
        });
        html += '</tbody></table>';
    }
    html += '</div>';
    document.getElementById('diagContainer').innerHTML = html;
}

function renderMermaidDiagrams() {
    if (!lastData) return;
    var box = document.getElementById('mermaidContainer');
    var html = '<h4 style="margin:0 0 8px">درخت فایل‌ها</h4><div class="mermaid-wrap"><div class="mermaid" id="mTree">' + escHtml(lastData.mermaid_tree) + '</div></div>';
    if (lastData.mermaid_calls) {
        html += '<h4 style="margin:16px 0 8px">گراف فراخوانی (Call Graph)</h4><div class="mermaid-wrap"><div class="mermaid" id="mCalls">' + escHtml(lastData.mermaid_calls) + '</div></div>';
    }
    box.innerHTML = html;
    mermaidRendered = true;

    function runM() {
        if (window.mermaid) {
            window.mermaid.run({ nodes: box.querySelectorAll('.mermaid') }).catch(function(e) {
                box.insertAdjacentHTML('afterbegin', '<p style="color:#dc2626">خطا در رندر Mermaid: ' + escHtml(e.message || e) + '</p>');
            });
        }
    }
    if (!mermaidLoaded) {
        var s = document.createElement('script');
        s.src = 'https://cdn.jsdelivr.net/npm/mermaid@10/dist/mermaid.min.js';
        s.onload = function() {
            mermaidLoaded = true;
            window.mermaid.initialize({ startOnLoad: false, maxTextSize: 500000, securityLevel: 'loose' });
            runM();
        };
        document.head.appendChild(s);
    } else {
        runM();
    }
}

function runAnalysis() {
    var form = document.getElementById('analyzerForm');
    var btn = document.getElementById('btnGenerate');
    var errBox = document.getElementById('errBox');
    errBox.classList.remove('show');
    btn.classList.add('loading');
    btn.disabled = true;

    var fd = new FormData(form);
    fd.append('ajax', '1');
    document.querySelectorAll('#pathsList .path-input').forEach(function(inp) {
        var v = inp.value.trim();
        if (v) saveRecentPath(v);
    });

    fetch(window.location.href, { method: 'POST', body: fd })
        .then(function(r) { return r.json(); })
        .then(function(data) {
            btn.classList.remove('loading');
            btn.disabled = false;
            if (!data.ok) {
                errBox.textContent = data.error || 'خطا در تحلیل مسیر.';
                errBox.classList.add('show');
                return;
            }
            lastData = data;
            mermaidRendered = false;

            document.getElementById('output').value = data.output;

            // Update Stats Bar
            var tok = data.token_estimate || 0;
            var tokEl = document.getElementById('stTokens');
            tokEl.textContent = '~' + tok.toLocaleString();
            tokEl.className = 'stat-val ' + (tok < 32000 ? 'tok-ok' : (tok < 128000 ? 'tok-warn' : 'tok-danger'));

            var st = data.stats || {};
            document.getElementById('stFiles').textContent = (st.total_files || 0) + ' / ' + (st.total_dirs || 0);
            document.getElementById('stLines').textContent = (st.total_lines || 0).toLocaleString();
            document.getElementById('stOut').textContent = data.output_size + ' (' + data.elapsed_ms + 'ms)';

            // Update Interactive Tree (only reset if no manual tree filter was just applied)
            if (!Object.keys(excludedSet).length) {
                document.getElementById('treeFilterBox').innerHTML = renderInteractiveTree(data.tree_nodes);
            }
            renderDiagnostics(data);

            if (document.getElementById('tabMermaid').classList.contains('active')) {
                renderMermaidDiagrams();
            }
            showToast('گزارش با موفقیت تولید شد (' + data.elapsed_ms + 'ms)');
        })
        .catch(function(err) {
            btn.classList.remove('loading');
            btn.disabled = false;
            errBox.textContent = 'خطا در ارتباط با سرور: ' + err;
            errBox.classList.add('show');
        });
}

document.getElementById('analyzerForm').addEventListener('submit', function(e) {
    if (isDownloadSubmit) {
        isDownloadSubmit = false;
        document.getElementById('excludePathsInput').value = Object.keys(excludedSet).join(',');
        return; // allow normal POST for file download
    }
    e.preventDefault();
    runAnalysis();
});
</script>
</body>
</html>
