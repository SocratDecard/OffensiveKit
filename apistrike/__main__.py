"""APIStrike CLI."""
import click
import logging
from apistrike.engine import APIStrikeEngine
from apistrike.reporters.reporter import Reporter

logging.basicConfig(level=logging.INFO,
                    format="%(asctime)s [%(levelname)s] %(message)s")


@click.group()
def cli():
    """APIStrike — OWASP API Top 10 Security Scanner."""
    pass


@cli.command()
@click.option("--target", required=True, help="Base URL of the API (https://api.example.com)")
@click.option("--spec", "spec_path", default=None, help="OpenAPI 3.x / Swagger 2.0 spec file")
@click.option("--modules", default=None, help="Comma-separated modules to run (default: all)")
@click.option("--output", default="apistrike_report.json", help="Output file path")
@click.option("--format", "fmt", default="json",
              type=click.Choice(["json", "markdown", "sarif", "all"]))
@click.option("--timeout", default=10, help="HTTP request timeout in seconds")
def scan(target, spec_path, modules, output, fmt, timeout):
    """Run OWASP API Top 10 security scan against a target API."""
    mod_list = [m.strip() for m in modules.split(",")] if modules else None
    engine = APIStrikeEngine(target=target, spec_path=spec_path,
                             modules=mod_list, timeout=timeout)
    result = engine.run()

    if fmt in ("json", "all"):
        Reporter.to_json(result, output)
        click.echo(f"[+] JSON  → {output}")
    if fmt in ("markdown", "all"):
        md = output.replace(".json", ".md")
        Reporter.to_markdown(result, md)
        click.echo(f"[+] MD    → {md}")
    if fmt in ("sarif", "all"):
        sarif = output.replace(".json", ".sarif")
        Reporter.to_sarif(result, sarif)
        click.echo(f"[+] SARIF → {sarif}")

    s = result.stats
    click.echo(f"\n{'='*55}")
    click.echo(f"  Target   : {target}")
    click.echo(f"  Endpoints: {result.endpoints_tested}")
    click.echo(f"  Findings : {s['total_findings']} "
               f"(C:{s['critical']} H:{s['high']} M:{s['medium']} L:{s['low']})")
    click.echo(f"  OWASP IDs: {', '.join(s['owasp_ids_triggered']) or 'none triggered'}")
    click.echo(f"{'='*55}")


if __name__ == "__main__":
    cli()
