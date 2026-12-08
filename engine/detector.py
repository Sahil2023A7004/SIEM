"""
engine/detector.py - Central Detection Pipeline Orchestrator

Coordinates incoming events through:
1. Normalization & Database Storage
2. Correlation Engine (DNS, Flow, TLS)
3. Behavioural Analysis Engine
4. MITRE ATT&CK Enrichment
5. Alert Dispatch
"""

from typing import Any, Dict, List, Tuple
import database
from engine.correlation import correlation_engine
from engine.behaviour import behavioural_engine


class DetectionPipeline:
    """Orchestrates event correlation, threat analysis, and alert generation."""

    @staticmethod
    def process_security_event(event: Dict[str, Any]) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
        """
        Processes a TLS or network security event:
        - Validates and saves to MongoDB security_events
        - Correlates with DNS / session history
        - Evaluates against behavioural rules
        - Returns (event_id, alerts, correlation_info)
        """
        # Correlate first so QUIC or SNI-less sessions inherit DNS domain name cleanly
        corr_info = correlation_engine.correlate_tls_event(event)
        if not event.get("sni") and corr_info.get("correlated_domain"):
            domain = corr_info["correlated_domain"]
            event["sni"] = domain
            if isinstance(event.get("metadata"), dict):
                event["metadata"]["sni"] = domain

        # Store security event
        event_id = database.store_security_event(event)
        event["event_id"] = event_id

        # Behavioural analysis
        alerts = behavioural_engine.evaluate_tls_event(event, corr_info)

        return event_id, alerts, corr_info

    @staticmethod
    def process_network_flow(flow: Dict[str, Any]) -> Tuple[str, List[Dict[str, Any]], Dict[str, Any]]:
        """
        Processes a network flow record:
        - Correlates with known TLS sessions
        - Validates and saves to MongoDB network_flows
        - Evaluates for exfiltration volume
        """
        corr_info = correlation_engine.correlate_network_flow(flow)
        flow_id = database.store_network_flow(flow)
        alerts = behavioural_engine.evaluate_network_flow(flow, corr_info)
        return flow_id, alerts, corr_info

    @staticmethod
    def process_dns_event(dns_event: Dict[str, Any]) -> Tuple[str, Dict[str, Any]]:
        """
        Processes a DNS query/response:
        - Validates and stores in MongoDB dns_events
        - Registers resolution in CorrelationEngine
        """
        event_id = database.store_dns_event(dns_event)
        dns_event["event_id"] = event_id
        correlation_engine.register_dns_event(dns_event)
        behavioural_engine.evaluate_dns_event(dns_event)
        return event_id, dns_event


pipeline = DetectionPipeline()
