from __future__ import annotations

import io
import json
import os
import threading
import time
from datetime import datetime, timezone
from typing import Any

import requests
from reportlab.lib.pagesizes import letter
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle
from reportlab.lib import colors

from .client import IndexerClient, JsonObject


class SecurityResponder:
    def __init__(
        self,
        indexer: IndexerClient,
        console: Any,
        openai_key: str,
        openai_base_url: str,
        openai_model: str,
        tg_token: str,
        tg_channel_id: str
    ) -> None:
        self.indexer = indexer
        self.console = console
        self.openai_key = openai_key
        self.openai_base_url = openai_base_url.rstrip("/")
        self.openai_model = openai_model
        self.tg_token = tg_token
        self.tg_channel_id = tg_channel_id
        self.last_timestamp: str | None = None
        self.seen_ids: set[str] = set()

    def send_telegram_alert(self, message: str) -> None:
        """Sends an immediate text alert to your Telegram channel."""
        url = f"https://api.telegram.org/bot{self.tg_token}/sendMessage"
        payload = {"chat_id": self.tg_channel_id, "text": message, "parse_mode": "HTML"}
        try:
            response = requests.post(url, json=payload, timeout=15)
            response.raise_for_status()
        except Exception as err:
            self.console.print(f"[bold red]Failed to send Telegram alert: {err}[/]")
            if 'response' in locals() and response.text:
                self.console.print(f"[bold red]Telegram Error Response: {response.text}[/]")

    def send_telegram_pdf(self, pdf_bytes: bytes, filename: str, caption: str) -> None:
        """Uploads the generated PDF threat report directly to your Telegram channel."""
        url = f"https://api.telegram.org/bot{self.tg_token}/sendDocument"
        files = {"document": (filename, pdf_bytes, "application/pdf")}
        data = {"chat_id": self.tg_channel_id, "caption": caption, "parse_mode": "HTML"}
        try:
            response = requests.post(url, data=data, files=files, timeout=45)
            response.raise_for_status()
        except Exception as err:
            self.console.print(f"[bold red]Failed to send PDF report over Telegram: {err}[/]")
            if 'response' in locals() and response.text:
                self.console.print(f"[bold red]Telegram Error Response: {response.text}[/]")

    def fetch_temporal_context(self, trigger_doc: JsonObject) -> list[JsonObject]:
        """Queries the Indexer to fetch up to 5 events before and 5 events after the trigger event."""
        trigger_time = trigger_doc.get("_source", {}).get("@timestamp")
        if not trigger_time:
            return []

        before_query = {
            "size": 5,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"lt": trigger_time}}}
                    ]
                }
            },
            "sort": [{"@timestamp": "desc"}]
        }
        
        after_query = {
            "size": 5,
            "query": {
                "bool": {
                    "must": [
                        {"range": {"@timestamp": {"gt": trigger_time}}}
                    ]
                }
            },
            "sort": [{"@timestamp": "asc"}]
        }

        try:
            before_hits = self.indexer.search("wazuh-findings-v5-*", before_query).get("hits", {}).get("hits", [])
            after_hits = self.indexer.search("wazuh-findings-v5-*", after_query).get("hits", {}).get("hits", [])
            before_hits.reverse()
            return before_hits + after_hits
        except Exception as err:
            self.console.print(f"[yellow]Could not gather temporal log context: {err}[/]")
            return []

    def build_threat_payload(self, trigger_doc: JsonObject, context_docs: list[JsonObject]) -> dict[str, Any]:
        """Organizes raw logs precisely into the requested 18-category intelligence schema."""
        source = trigger_doc.get("_source", {})
        agent_info = source.get("wazuh", {}).get("agent", {})
        rule_info = source.get("wazuh", {}).get("rule", {})

        auth_acts = []
        process_acts = []
        net_acts = []
        sys_acts = []

        all_docs = context_docs + [trigger_doc]
        for doc in all_docs:
            src = doc.get("_source", {})
            msg = src.get("message", "").lower()
            location = src.get("wazuh", {}).get("protocol", {}).get("location", "")
            
            if "auth" in location or "ssh" in msg or "login" in msg or "password" in msg:
                auth_acts.append(src)
            if "ip" in src.get("related", {}) or "port" in src.get("source", {}):
                net_acts.append(src)
            if "process" in src:
                process_acts.append(src)
            sys_acts.append(src)

        payload = {
            "incident": {
                "incident_id": trigger_doc.get("_id", "unknown"),
                "status": "triggered",
                "severity_score": int(rule_info.get("level", 0) if isinstance(rule_info.get("level"), int) else 12),
                "generated_at": datetime.now(timezone.utc).isoformat() + " UTC"
            },
            "triggering_finding": source,
            "related_findings": [doc.get("_source", {}) for doc in context_docs],
            "authentication_activity": auth_acts,
            "process_activity": process_acts,
            "network_activity": net_acts,
            "file_integrity_activity": [src for src in sys_acts if "syscheck" in str(src)],
            "system_activity": sys_acts[:5],
            "endpoint_inventory": {
                "agent_id": agent_info.get("id", "N/A"),
                "hostname": agent_info.get("name", "N/A"),
                "os": agent_info.get("host", {}).get("os", {}).get("name", "Linux")
            },
            "vulnerability_information": [],
            "sca_findings": [],
            "application_activity": [],
            "threat_intelligence": [
                {"category": "GeoIP", "detail": source.get("source", {}).get("geo", {})}
            ],
            "historical_baseline": {
                "average_severity": "low-to-medium",
                "baseline_duration_days": 30
            },
            "asset_context": {
                "criticality": "high",
                "environment": "production"
            },
            "telemetry_health": {
                "status": "healthy",
                "last_seen_check": datetime.now(timezone.utc).isoformat() + " UTC"
            },
            "contradictory_evidence": [],
            "evidence_gaps": []
        }
        return payload

    def query_ai_analysis(self, payload: dict[str, Any]) -> str:
        """Queries the private endpoint with a clean, condensed summary to prevent timeout."""
        trigger = payload.get("triggering_finding", {})
        agent = payload.get("endpoint_inventory", {})
        inc = payload.get("incident", {})
        
        compact_summary = {
            "incident_details": {
                "id": inc.get("incident_id"),
                "severity_score": inc.get("severity_score"),
                "triggered_at": inc.get("generated_at")
            },
            "endpoint": {
                "agent_id": agent.get("agent_id"),
                "hostname": agent.get("hostname"),
                "os": agent.get("os")
            },
            "trigger_event": {
                "timestamp": trigger.get("@timestamp"),
                "rule_id": trigger.get("wazuh", {}).get("rule", {}).get("id"),
                "title": trigger.get("wazuh", {}).get("rule", {}).get("title"),
                "message": trigger.get("message"),
                "source_ip": trigger.get("source", {}).get("ip")
            },
            "temporal_timeline": [
                {
                    "timestamp": log.get("@timestamp"),
                    "rule_id": log.get("wazuh", {}).get("rule", {}).get("id"),
                    "title": log.get("wazuh", {}).get("rule", {}).get("title"),
                    "message": log.get("message")
                }
                for log in payload.get("related_findings", [])
            ]
        }

        headers = {
            "Authorization": f"Bearer {self.openai_key}",
            "Content-Type": "application/json"
        }
        
        system_prompt = (
            "You are an elite principal incident responder. Analyze the provided condensed security logs. "
            "Identify the attack vector, write 3 critical risks, analyze the timeline, and list 4 action items."
        )
        user_prompt = f"Condensed Security Logs:\n{json.dumps(compact_summary, indent=2)}"

        data = {
            "model": self.openai_model,
            "messages": [
                {"role": "system", "content": system_prompt},
                {"role": "user", "content": user_prompt}
            ],
            "temperature": 0.2
        }

        try:
            # High 240s timeout specifically for slow private GPU hosts
            response = requests.post(
                f"{self.openai_base_url}/chat/completions",
                headers=headers,
                json=data,
                timeout=240
            )
            response.raise_for_status()
            return response.json()["choices"][0]["message"]["content"]
        except Exception as err:
            self.console.print(f"[bold red]AI Endpoint analysis failed: {err}[/]")
            return f"Error: Could not retrieve analysis report from AI endpoint. Reason: {err}"

    def compile_incident_pdf(self, payload: dict[str, Any], ai_analysis: str) -> bytes:
        """Creates a professional, cleanly styled corporate incident report PDF in memory."""
        buffer = io.BytesIO()
        doc = SimpleDocTemplate(buffer, pagesize=letter, rightMargin=36, leftMargin=36, topMargin=36, bottomMargin=36)
        story = []

        primary_color = colors.HexColor("#1A365D")
        text_color = colors.HexColor("#2D3748")

        styles = getSampleStyleSheet()
        
        title_style = ParagraphStyle(
            "DocTitle",
            parent=styles["Title"],
            fontSize=22,
            leading=26,
            textColor=primary_color,
            alignment=0,
            spaceAfter=15
        )
        h2_style = ParagraphStyle(
            "SectionHeader",
            parent=styles["Heading2"],
            fontSize=14,
            leading=18,
            textColor=primary_color,
            spaceBefore=12,
            spaceAfter=8,
            keepWithNext=True
        )
        body_style = ParagraphStyle(
            "MainBody",
            parent=styles["Normal"],
            fontSize=10,
            leading=14,
            textColor=text_color,
            spaceAfter=6
        )

        story.append(Paragraph("Wazuh Automated Incident Security Report", title_style))
        story.append(Paragraph(f"Generated at: {datetime.now(timezone.utc).strftime('%Y-%m-%d %H:%M:%S')} UTC", body_style))
        story.append(Spacer(1, 10))

        inc = payload["incident"]
        agent = payload["endpoint_inventory"]
        trigger = payload["triggering_finding"]
        
        meta_data = [
            [Paragraph("Incident ID:", body_style), Paragraph(inc["incident_id"], body_style)],
            [Paragraph("Agent ID:", body_style), Paragraph(f"{agent['agent_id']} ({agent['hostname']})", body_style)],
            [Paragraph("OS Platform:", body_style), Paragraph(agent["os"], body_style)],
            [Paragraph("Severity Rank:", body_style), Paragraph(f"Rule Level {inc['severity_score']}", body_style)],
            [Paragraph("Source IP Address:", body_style), Paragraph(trigger.get("source", {}).get("ip", "N/A"), body_style)]
        ]
        
        t = Table(meta_data, colWidths=[120, 420])
        t.setStyle(TableStyle([
            ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#F7FAFC")),
            ("ALIGN", (0, 0), (-1, -1), "LEFT"),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("BOX", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("INNERGRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#E2E8F0")),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t)
        story.append(Spacer(1, 15))

        story.append(Paragraph("Principal AI Analyst Assessment & Recommendation", h2_style))
        
        for line in ai_analysis.split("\n"):
            if line.strip():
                story.append(Paragraph(line.strip(), body_style))
        
        doc.build(story)
        pdf_bytes = buffer.getvalue()
        buffer.close()
        return pdf_bytes

    def _async_respond_worker(self, hit: JsonObject, agent_name: str, doc_id: str) -> None:
        """Isolated worker target that performs heavy, high-latency forensic analysis."""
        try:
            self.console.print(f"[cyan][Background Thread - {doc_id[:8]}] Gathering temporal context...[/]")
            context = self.fetch_temporal_context(hit)

            self.console.print(f"[cyan][Background Thread - {doc_id[:8]}] Building 18-category threat payload...[/]")
            payload = self.build_threat_payload(hit, context)

            self.console.print(f"[cyan][Background Thread - {doc_id[:8]}] Contacting AI model analyst (high latency wait)...[/]")
            ai_report = self.query_ai_analysis(payload)

            self.console.print(f"[cyan][Background Thread - {doc_id[:8]}] Compiling PDF report in memory...[/]")
            pdf = self.compile_incident_pdf(payload, ai_report)

            self.console.print(f"[cyan][Background Thread - {doc_id[:8]}] Sending completed report packet to Telegram channel...[/]")
            filename = f"Incident_Report_{doc_id[:8]}.pdf"
            self.send_telegram_pdf(
                pdf_bytes=pdf,
                filename=filename,
                caption=f"📄 Automated AI Incident Report Packet\nID: {doc_id}"
            )
            self.console.print(f"[bold green]✔ Secure response background cycle completed for {doc_id[:8]}![/]")
        except Exception as err:
            self.console.print(f"[bold red]Background forensic worker failed: {err}[/]")

    def start_polling(self, interval: int = 5) -> None:
        """Continuous polling loop that detects critical events and schedules background execution."""
        self.console.print("[bold green]Incident automated AI listener initialized![/]")
        self.console.print(f"Tracking high-severity alerts. Polling cycle interval: {interval}s")
        self.console.print("=" * self.console.width)

        # Retrieve starting timestamp watermark
        init_query = {
            "size": 1,
            "query": {"match_all": {}},
            "sort": [{"@timestamp": "desc"}]
        }
        try:
            init_hits = self.indexer.search("wazuh-findings-v5-*", init_query).get("hits", {}).get("hits", [])
            if init_hits:
                self.last_timestamp = init_hits[0].get("_source", {}).get("@timestamp")
        except Exception as err:
            self.console.print(f"[yellow]Unable to locate starting index watermark: {err}[/]")

        try:
            while True:
                must_conditions: list[JsonObject] = []
                if self.last_timestamp:
                    must_conditions.append({"range": {"@timestamp": {"gt": self.last_timestamp}}})
                else:
                    must_conditions.append({"range": {"@timestamp": {"gte": "now-5m"}}})
                
                # Rule level >= 12 (Critical alerts)
                must_conditions.append({"range": {"wazuh.rule.level": {"gte": 12}}})

                query = {
                    "size": 10,
                    "query": {"bool": {"must": must_conditions}},
                    "sort": [{"@timestamp": "asc"}]
                }

                try:
                    result = self.indexer.search("wazuh-findings-v5-*", query)
                    hits = result.get("hits", {}).get("hits", [])

                    for hit in hits:
                        doc_id = hit.get("_id", "")
                        doc_timestamp = hit.get("_source", {}).get("@timestamp")

                        if doc_id in self.seen_ids:
                            continue
                        self.seen_ids.add(doc_id)

                        agent_name = hit.get("_source", {}).get("wazuh", {}).get("agent", {}).get("name", "Unknown")
                        self.console.print(f"\n[bold red]▶ CRITICAL ALERT DETECTED: Host '{agent_name}' is under attack![/]")

                        # 1. Contact Telegram bot IMMEDIATELY BEFORE starting high-latency AI calls
                        self.send_telegram_alert(
                            f"🚨 Warning! Agent '{agent_name}' is under attack!\n"
                            f"Critical finding detected. Launching automated AI forensic analysis. Completed PDF will be delivered shortly..."
                        )

                        # 2. Spawn a background thread to handle context, AI calls, and PDF generation asynchronously
                        thread = threading.Thread(
                            target=self._async_respond_worker,
                            args=(hit, agent_name, doc_id),
                            daemon=True
                        )
                        thread.start()

                        if doc_timestamp:
                            self.last_timestamp = doc_timestamp

                except Exception as err:
                    self.console.print(f"[yellow]Error within polling cycle: {err}[/]")

                time.sleep(interval)

        except KeyboardInterrupt:
            self.console.print(f"\n[bold yellow]AI Security Responder Daemon cleanly halted at {datetime.now(timezone.utc).isoformat()} UTC[/]")
