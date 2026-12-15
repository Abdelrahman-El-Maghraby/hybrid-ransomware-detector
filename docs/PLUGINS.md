# Detector plugins

A detector plugin adds one detection layer to Aegis Sentinel from an installed
Python package. The scanner's code is not edited, and nothing runs unless the
plugin is named in `PLUGINS`.

Code: `engine/plugins.py`. Example: `examples/plugins/aegis_marker_plugin`.
Tests: `tests/test_detector_plugins.py`.

## Writing a plugin

A plugin is an object with these attributes:

| Attribute | Meaning |
|---|---|
| `name` | lower-case letters, digits, `-` and `_`, at most 40 characters; must equal the entry point name |
| `api_version` | `1` (this scanner's `engine.plugins.API_VERSION`) |
| `heavy` | `True` for a slow plugin (a model, a network call); default `False` |
| `applies(item)` | return `False` to skip a file cheaply |
| `inspect(item)` | return an `engine.plugins.PluginFinding` |

`item` is a `PluginInput`: `path`, `display` (the name in the report, such as
`mail.eml!/invoice.pdf`), `size`, `sha256`, `depth` (0 for a top-level file,
+1 per container level) and `data` (the whole file when it is 64 MiB or less,
else `None`: read `path` in chunks).

`PluginFinding` has `level` (`none`, `low`, `medium` or `high`), `reasons` (short
sentences; at most 10 are kept, each cut at 200 characters) and `details` (a JSON
object; over 8 KiB it is replaced by a note saying so).

Offer the class through the `aegis_sentinel.detectors` entry point group:

```toml
[project.entry-points."aegis_sentinel.detectors"]
marker = "aegis_marker_plugin:MarkerPlugin"
```

The entry point may name a class (the scanner creates one object) or an object.

## Turning it on

```
pip install ./examples/plugins/aegis_marker_plugin   # into the scanner's environment
PLUGINS=marker
PLUGIN_MAX_POINTS=0        # default: report only
```

| Setting | Default | Meaning |
|---|---|---|
| `PLUGINS` | empty | plugins to load, comma-separated. An installed plugin that is not listed never runs. |
| `PLUGIN_MAX_POINTS` | `0` | points a `high` finding adds (`medium` half, `low` a quarter). `0` reports the finding without scoring it. Range 0 to 20. |

Check what is installed and try a plugin on files outside the scanner:

```
python tools/plugins.py
python tools/plugins.py --try marker some-file.bin
```

A plugin that is listed but not installed, fails to import, was written for
another API version or has the wrong shape is logged as a warning when the
scanner starts and kept in `scanner.plugin_problems`; the other plugins and the
scanner still start. Scan workers start the same Python, so a plugin must be
installed in that environment (a path added only in one process is not enough).

## What a plugin changes in a result

Each plugin runs as the layer `plugin:<name>`:

- fast plugins after the built-in fast layers and before the first slow one;
  slow plugins with the slow layers, before the sandbox, which stays last;
- members of archives, mails and other containers go through the plugins too;
- the finding is stored as `scan_results["plugin:<name>"]`:
  `{"level", "reasons", "details", "scored_points"}`, and the layer is listed in
  `provenance.layers_run` (or `layers_not_applicable` when `applies()` said no);
- an exception or a return value that breaks the rules above is that layer's
  error: `scan_results.layer_errors["plugin:<name>"]`, `provenance.layers_failed`,
  and the scan is `partial` with the plugin named in `incomplete_reasons`. The
  other layers' findings and the score are kept.

`scan_results` may grow with new layers (`api/scan_result.schema.json`), so the
schema version does not change.

## Scoring

With `PLUGIN_MAX_POINTS` at 0 (the default) a plugin changes no score. With a
value above 0, each plugin finding adds one `detector_plugin` contribution in the
**statistical** category:

- the statistical category is capped at 20 points, shared with the ML layer;
- statistical (and semantic) evidence alone never takes a file above Medium (49).

So plugins alone can take a clean file to Low (20) at most, and with only
semantic evidence beside them to Medium at most. Next to hard evidence from the
built-in layers a plugin adds up to 20 points. Raising these limits would be a
change to the scoring rules and needs its own review.

## Security

A plugin is code that runs inside the scan worker, with the worker's limits
(time, memory, isolation) and the worker's access. Install only plugins you
trust, from a source you control, and list them explicitly in `PLUGINS`. The
scanner does not download or update plugins.
