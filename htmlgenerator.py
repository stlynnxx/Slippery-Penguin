import json

from yattag import Doc


def generate_PDF(b_exp, filepath_walk_results=None, filepath_security_findings=None):
    try:
        with open("art.txt", "r") as f:
            f.read()
    except FileNotFoundError:
        pass
    doc, tag, text = Doc().tagtext()
    with tag("html", lang="en"):
        with tag("head"):
            with tag("meta", charset="utf-8"):
                pass
            with tag("title"):
                text("Slippery Penguin PDF Report")

            with tag("style"):
                doc.asis("""
                @page {
                    margin: 0.5cm;              
                    size: Letter;                 
                    @top-right {
                        content: "Page " counter(page) " of " counter(pages);}}
""")

            with tag("style"):
                doc.asis("""
                    body::before {
                        position: fixed;
                        bottom: 5px;
                        top: 50%;
                        left: 50%;
                        transform: translate(-50%, 0);
                        font-family: monospace;
                        font-size: 10px;
                        line-height: 8px;
                        color: rgba(0, 100, 0, 0.05);  
                        white-space: pre;
                        z-index: 0;
                        pointer-events: none;
                        width: 100%;      
                        text-align: center; 
                    }

                    body {
                        margin: 10;
                        padding: 20px;
                        background: #1a1a1a;
                        color: #00ff00;
                    }

                    .header {
                        text-align: center;
                        border: 2px solid green;
                        border-radius: 10px;
                        padding: 20px;
                        margin-bottom: 20px;
                        background: black;
                        page-break-after: avoid;
                    }
                    .section {
                        margin: 0;         
                        padding: 8px;    
                        background: #000;
                        border-left: 4px solid darkgreen;
                        border-bottom: 4px solid darkgreen;
                        border-right: 4px solid darkgreen;
                        border-top: 4px solid darkgreen;
                        border-left: 4px solid darkgreen;
                        border-radius: 10px;
                        page-break-after: always;  
                        page-break-inside: avoid;
                    }

                    .binary-title {
                        color: #00ff00;
                        border-bottom: 1px solid #00ff00;
                        padding-bottom: 8px;
                        margin-top: 20px;
                    }

                    .result-block {
                        margin: 5px 0;
                        padding: 10px;
                        background: #111;
                        border-left: 1px dashed darkgreen;
                        border-bottom: 1px dashed darkgreen;
                        border-radius: 4px;
                        page-break-inside: avoid;
                    }

                    .result-label {
                        font-weight: bold;
                        color: #00cc00;
                        margin-bottom: 5px;
                    }

                    pre {
                        background: #1a1a1a;
                        color: #00ff00;
                        padding: 10px;
                        border-radius: 5px;
                          
                        overflow: hidden;   
                        margin: 0;
                        font-size: 10px;
                    }

                    h1, h2, h3 {
                        color: #00ff00;
                    }
                """)

        with tag("body"):
            # Header
            with tag("div", klass="header"):
                with tag("h1"):
                    text("Slippery Penguin")
                with tag("p"):
                    text("Results Reporting")

            # Binary Results
            if not b_exp:
                with tag("p"):
                    text("No results available")
            for binary_path in sorted(b_exp.keys()):
                with tag("div", klass="section"):
                    with tag("h3", klass="binary-title"):
                        text(binary_path)
                    binary_data = b_exp[binary_path]

                    # with tag('pre'):
                    #    strings = binary_data.get("strings", [])
                    #    if strings:
                    #        for s in strings:
                    #            text(s)
                    #            doc.stag('br')
                    #    else:
                    #        text("No data")

                    with tag("div", klass="result-block"):
                        with tag("div", klass="result-label"):
                            text("Runtime trace execution status and diagnostics:")
                        with tag("pre"):
                            runtime_trace = binary_data.get("runtime_trace", {})
                            if not runtime_trace:
                                text("Not executed")
                            else:
                                text(
                                    json.dumps(runtime_trace, indent=2, sort_keys=True)
                                )

                    with tag("div", klass="result-block"):
                        with tag("div", klass="result-label"):
                            text("Runtime observations (strace):")
                        with tag("pre"):
                            strace = binary_data.get("strace", [])
                            if not strace:
                                text("No results available")
                            elif isinstance(strace, list):
                                text("\n".join(str(s) for s in strace[:50]))
                            else:
                                text(strace if strace else "No data")

                    with tag("div", klass="result-block"):
                        with tag("div", klass="result-label"):
                            text("Deduplicated Findings:")
                        with tag("pre"):
                            findings = binary_data.get("findings", [])
                            if not findings:
                                text("No findings")
                            else:
                                for finding in findings:
                                    severity = (
                                        f" ({finding.get('severity')})"
                                        if finding.get("severity")
                                        else ""
                                    )
                                    context = (
                                        f" [{finding.get('context')}]"
                                        if finding.get("context")
                                        else ""
                                    )
                                    text(
                                        f"{finding.get('finding_type')}: {finding.get('rule')}{severity}{context} -> {finding.get('evidence')}\n"
                                    )
                with tag("div", klass="result-block"):
                    with tag("div", klass="result-label"):
                        text("Timeouts:")
                        with tag("pre"):
                            timeouts = binary_data.get("timeouts", [])
                            if not timeouts:
                                text("No results available")
                            elif isinstance(timeouts, list):
                                text("\n".join(str(t) for t in timeouts[:50]))
                            else:
                                text(timeouts if timeouts else "No data")
            # File stuffs
            if filepath_walk_results:
                with tag("div", klass="section"):
                    with tag("h2"):
                        text("Directory Traversal Results")

                    for directory, contents in filepath_walk_results.items():
                        with tag("h3"):
                            text(directory)
            if filepath_security_findings:
                with tag("div", klass="section"):
                    with tag("h2"):
                        text("Filesystem Security Findings")

                    for finding in filepath_security_findings:
                        with tag("h3"):
                            text(finding["path"])

    return doc.getvalue()


def escape_json_for_html(data):
    return (
        json.dumps(data)
        .replace("<", "\\u003c")
        .replace(">", "\\u003e")
        .replace("&", "\\u0026")
    )


def generate_report(
    b_exp,
    default_binary=None,
    filepath_walk_results=None,
    filepath_security_findings=None,
):

    try:
        with open("art.txt", "r") as f:
            ascii_art = f.read()
    except FileNotFoundError:
        ascii_art = ""

    doc, tag, text = Doc().tagtext()

    if default_binary is None and b_exp:
        default_binary = next(iter(b_exp.keys()))

    with tag("html", lang="en"):
        with tag("head"):
            with tag("meta", charset="utf-8"):
                pass
            with tag(
                "meta", name="viewport", content="width=device-width, initial-scale=1.0"
            ):
                pass
            with tag("title"):
                text("Slippery Penguin Report")

            with tag("style"):
                encoded = ascii_art.replace("\n", "\\A").replace('"', '\\"')
                doc.asis(f'''
                      body::before {{
                        content: "{encoded}";
                        position: fixed;
                        top: 88%;  
                        left: 90%;
                        transform: translate(-50%, -50%);
                        font-family: monospace;
                        font-size: 10px;
                        line-height: 8px;
                        color: gba(0, 100, 0, 0.1);  
                        white-space: pre;
                        z-index: 0;  
                        pointer-events: none;
                        max-width: 80vw;
                        overflow: hidden;
                    }}

                    body {{ 
                        margin: 0;
                        padding: 20px;
                        background: #1a1a1a;
                        color: #00ff00;
                        position: relative;  
                    }}
                    .header {{
                        text-align: center;
                        border: 2px solid green;
                        border-radius: 10px;
                        padding: 20px;
                        margin-bottom: 20px;
                        background: black;
                        
                    }}
                    .section {{
                        margin: 15px 0;
                        padding: 15px;
                        background: #000;
                        border-left: 4px solid darkgreen;
                        border-bottom: 4px solid darkgreen;
                        
                    }}
                    pre {{
                        background: #1a1a1a;
                        color: #00ff00;
                        padding: 10px;
                        border-radius: 5px;
                        max-height: 200px;
                        overflow-y: scroll;
                        overflow-x: auto;
                    }}
                    select {{ 
                        padding: 8px;
                        font-size: 14px;
                        margin-bottom: 20px;
                    }}
                    h1, h2, h3 {{ 
                        color: #00ff00;
                    }}
                ''')

        with tag("body"):
            # Header
            with tag("div", klass="header"):
                with tag("h1"):
                    text("Slippery Penguin")
                with tag("p"):
                    text("Results Reporting")

            # Dropdown
            with tag("h2"):
                text("Binaries:")
            with tag("select", id="binary-select"):
                for binary_path in sorted(b_exp.keys()):
                    display = binary_path.split("/")[-1]
                    selected = "selected" if binary_path == default_binary else ""
                    with tag("option", value=binary_path, klass=selected):
                        text(f"{display}")

            with tag("div", id="results"):
                pass
            if filepath_walk_results:
                with tag("div", klass="section"):
                    with tag("h2"):
                        text("Directory Traversal Results")

                    for directory, contents in filepath_walk_results.items():
                        with tag("h3"):
                            text(directory)
            if filepath_security_findings:
                with tag("div", klass="section"):
                    with tag("h2"):
                        text("Filesystem Security Findings")

                    for finding in filepath_security_findings:
                        with tag("h3"):
                            text(finding["path"])
            with tag("script", id="all-data", type="application/json"):
                doc.asis(escape_json_for_html(b_exp))

            # JavaScript
            js_code = """
            <script>
            (function() {
                const select = document.getElementById('binary-select');
                const resultsDiv = document.getElementById('results');
                const allData = JSON.parse(document.getElementById('all-data').textContent);

                /**
                 * Normalises a field value into a display string.
                 *
                 * - flags   : array of {string, severity} objects  => "string (severity)"
                 * - timeouts: a bare "timeout" string or an array   => plain text
                 * - others  : array of strings                      => joined lines
                 *
                 * Returns null when there is nothing to display.
                 */
                function formatContent(type, raw) {
                    if (!raw || (Array.isArray(raw) && raw.length === 0)) {
                        return null;
                    }
                    
                    if (type === 'flags' && Array.isArray(raw)) {
                        const lines = raw.slice(0, 50).map(function(f) {
                            if (f && typeof f === 'object') {
                                // INCLUDE CONTEXT FIELD TO MATCH PDF OUTPUT
                                var str = f.string || 'N/A';
                                var sev = f.severity || 'N/A';
                                var ctx = f.context || '';
                                // Match PDF format: "string (severity)-context"
                                return str + ' (' + sev + ')' + (ctx ? '-' + ctx : '');
                            }
                            return String(f);
                        });
                        return lines.join('\\n');
                    }


                    if (type === 'findings' && Array.isArray(raw)) {
                        return raw.map(function(f) {
                            var severity = f.severity ? ' (' + f.severity + ')' : '';
                            var context = f.context ? ' [' + f.context + ']' : '';
                            return f.finding_type + ': ' + f.rule + severity + context + ' -> ' + f.evidence;
                        }).join('\\n');
                    }

                    if (type === 'runtime_trace' && typeof raw === 'object') {
                        return JSON.stringify(raw, null, 2);
                    }

                    if (type === 'timeouts') {
                        // Stored as a bare string ("timeout") for a single hit,
                        // or as an array when multiple scans timed out.
                        if (typeof raw === 'string') {
                            return raw;
                        }
                        if (Array.isArray(raw)) {
                            return raw.slice(0, 50).map(String).join('\\n');
                        }
                    }

                    if (Array.isArray(raw)) {
                        return raw.slice(0, 50).join('\\n');
                    }

                    return String(raw);
                }

                function render(binary) {
                    const data = allData[binary] || {};
                    resultsDiv.innerHTML = '';

                    ['strings', 'findings', 'runtime_trace', 'strace', 'timeouts'].forEach(function(type) {
                        const section = document.createElement('div');
                        section.className = 'section';

                        const heading = document.createElement('h3');
                        const labels = {
                            strings: 'Static analysis: Strings',
                            flags: 'Static analysis: Flags',
                            gtfo: 'Static analysis: GTFOBins matches',
                            findings: 'Deduplicated Findings',
                            capabilities: 'Static analysis: Linux capabilities',
                            runtime_trace: 'Runtime trace execution status and diagnostics',
                            strace: 'Runtime observations (strace)',
                            timeouts: 'Analysis timeouts'
                        };
                        heading.textContent = labels[type] || type;
                        section.appendChild(heading);

                        const displayText = formatContent(type, data[type]);
                        if (displayText !== null) {
                            const pre = document.createElement('pre');
                            pre.textContent = displayText;
                            section.appendChild(pre);
                        } else {
                            const msg = document.createElement('p');
                            // Specific message for GTFOBins as requested
                            msg.textContent = (type === 'gtfo') ? 'No matches found' : 'No results';
                            section.appendChild(msg);
                        }

                        resultsDiv.appendChild(section);
                    });
                }

                select.addEventListener('change', function() {
                    render(this.value);
                });

                render(select.value);
            })();
            </script>
            """
            doc.asis(js_code)

    return doc.getvalue()
