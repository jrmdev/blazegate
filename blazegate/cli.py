from __future__ import annotations

import argparse
import logging
from pathlib import Path
import sys

from blazegate.config import ConfigError, DEFAULT_SAMPLE_PATH, GatewayConfig, load_config, render_sample_config
from blazegate.runtime import GatewayService, RuntimeErrorWithContext, run_checks


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="blazegate")
    parser.add_argument("--config", help="Path to a TOML config file")

    subparsers = parser.add_subparsers(dest="command", required=True)
    subparsers.add_parser("start", help="Start the hotspot gateway")
    subparsers.add_parser("check", help="Validate config and host prerequisites")
    subparsers.add_parser("stop", help="Stop a running hotspot gateway")
    print_parser = subparsers.add_parser(
        "print-sample-config",
        help="Write a sample TOML config to stdout or a file",
    )
    print_parser.add_argument(
        "--output",
        default=DEFAULT_SAMPLE_PATH,
        help="Optional path to write the sample config; use - for stdout",
    )
    return parser


def configure_logging(level: str) -> None:
    logging.basicConfig(
        level=getattr(logging, level.upper(), logging.INFO),
        format="%(asctime)s %(levelname)s %(name)s: %(message)s",
    )


def load_runtime_config(args: argparse.Namespace) -> GatewayConfig:
    return load_config(args.config)


def command_print_sample(args: argparse.Namespace) -> int:
    sample = render_sample_config()
    if args.output == "-":
        sys.stdout.write(sample)
        return 0
    output_path = Path(args.output).expanduser()
    output_path.write_text(sample, encoding="utf-8")
    print(output_path)
    return 0


def command_check(args: argparse.Namespace) -> int:
    config = load_runtime_config(args)
    configure_logging(config.logging.level)
    result = run_checks(config)
    for line in result.lines:
        print(line)
    return 0 if result.ok else 1


def command_start(args: argparse.Namespace) -> int:
    config = load_runtime_config(args)
    configure_logging(config.logging.level)
    service = GatewayService(config)
    return service.run()


def command_stop(args: argparse.Namespace) -> int:
    config = load_runtime_config(args)
    configure_logging(config.logging.level)
    service = GatewayService(config)
    return service.stop()


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)

    try:
        if args.command == "print-sample-config":
            return command_print_sample(args)
        if args.command == "check":
            return command_check(args)
        if args.command == "start":
            return command_start(args)
        if args.command == "stop":
            return command_stop(args)
        parser.error(f"unknown command {args.command}")
    except (RuntimeErrorWithContext, ConfigError, OSError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    return 0
