"""
Tests for Real Windows Host Telemetry & Endpoint Collector
"""
import pytest
from services.endpoint.real_collector import real_collector


def test_real_host_telemetry():
    host = real_collector.get_host_telemetry()
    assert "hostname" in host
    assert len(host["hostname"]) > 0
    assert "os_version" in host
    assert "cpu_percent" in host
    assert host["cpu_percent"] >= 0.0
    assert "memory_percent" in host
    assert host["memory_percent"] > 0.0


def test_real_process_collection():
    procs = real_collector.get_real_processes(limit=10)
    assert len(procs) > 0
    first = procs[0]
    assert "pid" in first
    assert "name" in first
    assert "memory_percent" in first


def test_real_network_connections():
    conns = real_collector.get_active_network_connections(limit=10)
    assert isinstance(conns, list)


def test_real_anomaly_scan():
    anomalies = real_collector.scan_for_process_anomalies()
    assert isinstance(anomalies, list)
