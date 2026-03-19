#!/bin/bash
export BLAZEGATE_DASHBOARD_HOST=0.0.0.0
export BLAZEGATE_DASHBOARD_PORT=5566
export BLAZEGATE_DASHBOARD_DEBUG=0
sudo -E .venv/bin/blazegate-console
