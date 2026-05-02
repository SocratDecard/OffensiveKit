"""OsintKit CLI."""
import click
import json
import logging
from osintkit.engine import OsintKitEngine
from osintkit.reporters.reporter import OsintReporter

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")


@click.group()
def cli():
    """OsintKit — Passive Reconnaissance Framework."""
    pass


@cli.command()
@click.option("--target", required=True,
              help="Domain, IP, email, or username to investigate")
@click.option("--modules", default="all",
              help="Comma-separated: dns,whois,subdomains,headers,emails,asn,shodan")
@click.option("--output", default="osint_report.json")
@click.option("--format", "fmt", default="json",
              type=click.Choice(["json", "markdown", "all"]))
@click.option("--timeout", default=15)
def recon(target, modules, output, fmt, timeout):
    """Run passive OSINT reconnaissance against a target."""
    mod_list = [m.strip() for m in modules.split(",")]
    engine = OsintKitEngine(target=target, modules=mod_list, timeout=timeout)
    result = engine.run()

    if fmt in ("json", "all"):
        OsintReporter.to_json(result, output)
        click.echo(f"[+] JSON  → {output}")
    if fmt in ("markdown", "all"):
        md = output.replace(".json", ".md")
        OsintReporter.to_markdown(result, md)
        click.echo(f"[+] MD    → {md}")

    s = result.summary
    click.echo(f"\n{'='*55}")
    click.echo(f"  Target     : {target} ({result.target_type})")
    click.echo(f"  IPs        : {', '.join(s.get('ip_addresses', [])) or 'none'}")
    click.echo(f"  Subdomains : {s.get('subdomains_found', 0)}")
    click.echo(f"  Emails     : {s.get('emails_found', 0)}")
    click.echo(f"  Open ports : {s.get('open_ports', [])}")
    click.echo(f"  ASN        : {s.get('asn') or 'unknown'}")
    click.echo(f"{'='*55}")


if __name__ == "__main__":
    cli()
