import json
import logging
from xml.sax.saxutils import escape

try:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

    # brand neutrals: ink headers with sand text, sand rows, hairline grid
    INK, SAND, HAIRLINE = colors.HexColor("#121212"), colors.HexColor("#F3EDE2"), colors.HexColor("#E4DFD5")
except ImportError:
    letter = None

MAX_EVENT_TEXT = 300


class PDFGenerator:
    def __init__(self, output_path):
        self.output_path = output_path
        self.logger = logging.getLogger(__name__)
        if letter:
            self.styles = getSampleStyleSheet()
        else:
            self.styles = None

    def generate(self, details, events):
        if not letter:
            msg = "ReportLab not found. PDF generation disabled."
            self.logger.error(msg)
            raise RuntimeError(msg)

        doc = SimpleDocTemplate(self.output_path, pagesize=letter)
        elements = []

        # Title
        filename = escape(str(details.get('filename') or 'unknown'))
        elements.append(Paragraph(f"Analysis Report: {filename}", self.styles['Title']))
        elements.append(Spacer(1, 12))

        # Summary Table
        summary_data = [
            ["Attribute", "Value"],
            ["Verdict", escape(str(details.get('verdict') or "Unknown"))],
            ["Threat Score", str(details.get('threat_score') or 0)],
            ["SHA256", escape(str(details.get('sha256') or ""))],
            ["MD5", escape(str(details.get('md5') or ""))],
            ["Size", f"{details.get('size_bytes', 0)} bytes"],
            ["Started At", escape(str(details.get('started_at') or ""))],
            ["Finished At", escape(str(details.get('finished_at') or ""))],
        ]
        t = Table(summary_data, colWidths=[100, 350])
        t.setStyle(
            TableStyle(
                [
                    ('BACKGROUND', (0, 0), (-1, 0), INK),
                    ('TEXTCOLOR', (0, 0), (-1, 0), SAND),
                    ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
                    ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
                    ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
                    ('BACKGROUND', (0, 1), (-1, -1), SAND),
                    ('GRID', (0, 0), (-1, -1), 0.5, HAIRLINE),
                ]
            )
        )
        elements.append(t)
        elements.append(Spacer(1, 24))

        # The file itself (static analysis)
        try:
            findings = json.loads(details.get('scoring') or "{}").get('findings') or {}
            static, archive = findings.get('static') or {}, findings.get('archive') or {}
            url, internet = findings.get('url') or {}, findings.get('internet') or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            static, archive, url, internet = {}, {}, {}, {}
        if static:
            from yemu.core.report_model import static_rows

            elements.append(Paragraph("File", self.styles['Heading2']))
            for name, value in static_rows(static, archive, url, internet):
                elements.append(Paragraph(f"<b>{escape(name)}:</b> {escape(str(value))}", self.styles['Normal']))
            for text in static.get('signals', []):
                scored = " (scored)" if text in static.get('strong', []) else ""
                elements.append(Paragraph(f"Signal{scored}: {escape(text)}", self.styles['Normal']))
            ind = static.get('indicators') or {}
            for label_, key in (("URL", "urls"), ("IP address", "ips"), ("Registry key", "registry")):
                for value in ind.get(key, [])[:40]:
                    elements.append(Paragraph(f"{label_}: {escape(value)}", self.styles['Normal']))
            elements.append(Spacer(1, 24))

        # capa: capabilities and MITRE ATT&CK techniques
        try:
            capa = (json.loads(details.get('scoring') or "{}").get('findings') or {}).get('capa') or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            capa = {}
        if capa:
            elements.append(Paragraph("Capabilities (capa)", self.styles['Heading2']))
            for t in capa.get('techniques', []):
                elements.append(
                    Paragraph(
                        f"<b>{escape(t['id'])} {escape(t['name'])}</b> ({escape(t.get('category', ''))}): "
                        + escape("; ".join(t.get('capabilities', []))),
                        self.styles['Normal'],
                    )
                )
            names = [c['name'] for c in capa.get('capabilities', [])]
            if names:
                elements.append(Paragraph("All capabilities: " + escape(", ".join(names)), self.styles['Normal']))
            elements.append(Spacer(1, 24))

        # memory forensics (Volatility)
        try:
            memory = (json.loads(details.get('scoring') or "{}").get('findings') or {}).get('memory') or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            memory = {}
        if memory.get('checked'):
            elements.append(Paragraph("Memory (Volatility)", self.styles['Heading2']))
            elements.append(
                Paragraph(
                    f"{memory.get('process_count', 0)} processes and {memory.get('socket_count', 0)} network sockets "
                    "in the guest's memory at the end of the run.",
                    self.styles['Normal'],
                )
            )
            for i in memory.get('injected', [])[:40]:
                mark = " (the sample)" if i.get('sample') else ""
                elements.append(
                    Paragraph(
                        f"Injected code{escape(mark)}: {escape(str(i.get('process')))} ({i.get('pid')}) at "
                        + escape(f"{i.get('start')}, {i.get('protection')} {i.get('header')}"),
                        self.styles['Normal'],
                    )
                )
            for h in memory.get('hidden', [])[:40]:
                elements.append(
                    Paragraph(f"Hidden process: {escape(str(h.get('name')))} ({h.get('pid')})", self.styles['Normal'])
                )
            if memory.get('hooks'):
                elements.append(Paragraph(f"Hooked system calls: {len(memory['hooks'])}", self.styles['Normal']))
            elements.append(Spacer(1, 24))

        # Suricata
        try:
            suricata = (json.loads(details.get('scoring') or "{}").get('findings') or {}).get('suricata') or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            suricata = {}
        if suricata:
            rules = suricata.get('rules') or {}
            elements.append(Paragraph("Network signatures (Suricata)", self.styles['Heading2']))
            elements.append(
                Paragraph(
                    escape(f"{rules.get('rules', 0):,} rules ({rules.get('source', '?')}). Shown, not scored."),
                    self.styles['Normal'],
                )
            )
            for key, title in (('alerts', "In the capture"), ('decrypted_alerts', "In decrypted HTTPS")):
                for a in (suricata.get(key) or [])[:40]:
                    elements.append(
                        Paragraph(
                            escape(
                                f"{title}: {a.get('signature')} (sid {a.get('sid')}), {a.get('src')} -> {a.get('dst')}"
                            ),
                            self.styles['Normal'],
                        )
                    )
            elements.append(Spacer(1, 24))

        # Sigma
        try:
            sigma = (json.loads(details.get('scoring') or "{}").get('findings') or {}).get('sigma') or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            sigma = {}
        if sigma:
            rules = sigma.get('rules') or {}
            elements.append(Paragraph("Sigma rules", self.styles['Heading2']))
            elements.append(
                Paragraph(
                    escape(
                        f"{len(sigma.get('matches') or [])} of {rules.get('rules', 0):,} SigmaHQ rules "
                        f"({rules.get('release', '?')}, Detection Rule License 1.1) matched. Shown, not scored."
                    ),
                    self.styles['Normal'],
                )
            )
            for m in (sigma.get('matches') or [])[:60]:
                elements.append(
                    Paragraph(
                        escape(f"{m.get('title')} ({m.get('level')}), by {m.get('author')}: {m.get('count')}x"),
                        self.styles['Normal'],
                    )
                )
            elements.append(Spacer(1, 24))

        # process dumps
        try:
            dumps = (json.loads(details.get('scoring') or "{}").get('findings') or {}).get('process_dumps') or []
        except (json.JSONDecodeError, TypeError, AttributeError):
            dumps = []
        if dumps:
            elements.append(Paragraph("Process dumps", self.styles['Heading2']))
            for d in dumps[:40]:
                text = f"{d.get('process')} ({d.get('pid')}) {d.get('start')}-{d.get('end')} {d.get('perms')}, "
                text += f"{d.get('size')} bytes {d.get('header') or ''}; YARA: {', '.join(d.get('yara') or []) or '-'}"
                elements.append(Paragraph(escape(text), self.styles['Normal']))
            elements.append(Spacer(1, 24))

        # malware configurations
        try:
            found = (json.loads(details.get('scoring') or "{}").get('findings') or {}).get('configs') or []
        except (json.JSONDecodeError, TypeError, AttributeError):
            found = []
        for c in found[:10]:
            elements.append(
                Paragraph(escape(f"Configuration: {c.get('family')} {c.get('version') or ''}"), self.styles['Heading2'])
            )
            lines = [f"Decoded from {c.get('source')}"]
            lines += [
                f"C2: {x.get('host')}" + (f":{x.get('port')}" if x.get('port') else "") for x in c.get('c2', [])[:20]
            ]
            lines += [f"Key ({k.get('kind')}): {k.get('value')}" for k in c.get('keys', [])[:5]]
            lines += [f"Campaign: {c['campaign_id']}"] if c.get('campaign_id') else []
            for line in lines:
                elements.append(Paragraph(escape(line[:300]), self.styles['Normal']))
            elements.append(Spacer(1, 24))

        # Interaction
        try:
            it = (json.loads(details.get('scoring') or "{}").get('findings') or {}).get('interaction') or {}
        except (json.JSONDecodeError, TypeError, AttributeError):
            it = {}
        if it:
            elements.append(Paragraph("Interaction", self.styles['Heading2']))
            lines = []
            if it.get('root') == "email":
                lines.append(f"Email: {it.get('subject') or '(no subject)'} from {it.get('sender', '')}")
            lines += [f"Attachment: {f.get('name')} ({f.get('size', 0):,} bytes)" for f in it.get('files') or []]
            lines += [f"Link: {lk.get('url')}" for lk in it.get('links') or []]
            lines += [f"{s.get('kind')}: {s.get('text')}" for s in (it.get('steps') or [])[:80]]
            for line in lines:
                elements.append(Paragraph(escape(line), self.styles['Normal']))
            elements.append(Spacer(1, 24))

        # YARA Matches
        elements.append(Paragraph("YARA Matches", self.styles['Heading2']))
        try:
            yara_matches_raw = details.get('yara_matches')
            yara_matches = json.loads(yara_matches_raw) if yara_matches_raw else []
        except (json.JSONDecodeError, TypeError):
            yara_matches = []

        if yara_matches:
            for match in yara_matches:
                if isinstance(match, dict):
                    rule = escape(str(match.get('rule', 'unknown')))
                    source = escape(str(match.get('source', 'unknown')).upper())
                    elements.append(Paragraph(f"Rule: <b>{rule}</b> ({source})", self.styles['Normal']))

                    # Meta & Tags
                    tags = match.get('tags', [])
                    if tags:
                        escaped_tags = [escape(str(t)) for t in tags]
                        elements.append(Paragraph(f"<i>Tags: {', '.join(escaped_tags)}</i>", self.styles['Normal']))

                    meta = match.get('meta', {})
                    if meta:
                        for k, v in meta.items():
                            elements.append(Paragraph(f"  - {escape(str(k))}: {escape(str(v))}", self.styles['Normal']))

                    # Process context
                    if source == 'MEMORY':
                        pid = escape(str(match.get('pid', 'N/A')))
                        proc = escape(str(match.get('process_name', 'unknown')))
                        path = escape(str(match.get('exe_path', 'unknown')))
                        elements.append(Paragraph(f"  Context: PID {pid} ({proc}) - {path}", self.styles['Normal']))

                    # Strings
                    strings = match.get('strings', [])
                    if strings:
                        elements.append(Paragraph("  Matched Strings:", self.styles['Normal']))
                        for s in strings[:10]:  # Limit to top 10 strings
                            s_id = escape(str(s.get('identifier', '')))
                            s_data = escape(str(s.get('data', '')))
                            s_offset = escape(str(s.get('offset', '')))
                            elements.append(Paragraph(f"    {s_offset}:{s_id}: {s_data}", self.styles['Normal']))
                        if len(strings) > 10:
                            elements.append(Paragraph(f"    ... and {len(strings) - 10} more", self.styles['Normal']))
                else:
                    elements.append(Paragraph(f"• {escape(str(match))}", self.styles['Normal']))
                elements.append(Spacer(1, 6))
        else:
            elements.append(Paragraph("No YARA matches found.", self.styles['Normal']))
        elements.append(Spacer(1, 12))

        # Behavioral Events
        elements.append(Paragraph("Behavioral Events (Top 50)", self.styles['Heading2']))
        event_data = [["Time", "Type", "Event"]]
        # YARA matches have their own section above, and one match with its strings can outgrow a page
        safe_events = [ev for ev in events or [] if ev.get('event_type') != 'yara']
        for ev in safe_events[:50]:
            ts = ev.get('timestamp', '')
            ev_type = ev.get('event_type', 'unknown')
            try:
                det = json.loads(ev['details']) if isinstance(ev['details'], str) else ev.get('details', {})
            except (json.JSONDecodeError, TypeError):
                det = {}

            if ev_type == 'process':
                desc = f"PID {det.get('pid', 'N/A')}: {det.get('action', 'unknown')} {det.get('path', '')}"
            elif ev_type == 'network':
                desc = f"Connect to {det.get('dst_ip', 'unknown')}:{det.get('dst_port', 'unknown')}"
            elif ev_type == 'file':
                desc = f"{det.get('action', 'unknown')} {det.get('path', 'unknown')}"
            else:
                desc = str(det)

            if len(desc) > MAX_EVENT_TEXT:  # a table row taller than a page stops the whole PDF
                desc = desc[:MAX_EVENT_TEXT] + "..."
            event_data.append([str(ts), ev_type, Paragraph(escape(desc), self.styles['Normal'])])

        et = Table(event_data, colWidths=[60, 60, 330])
        et.setStyle(
            TableStyle(
                [
                    ('BACKGROUND', (0, 0), (-1, 0), INK),
                    ('TEXTCOLOR', (0, 0), (-1, 0), SAND),
                    ('GRID', (0, 0), (-1, -1), 0.5, HAIRLINE),
                    ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                ]
            )
        )
        elements.append(et)

        try:
            doc.build(elements)
            self.logger.info(f"Successfully generated PDF report at {self.output_path}")
        except Exception as e:
            self.logger.error(f"Error building PDF doc: {e}")
            raise
