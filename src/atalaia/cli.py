from pathlib import Path
import sqlite3
import typer
import uvicorn
import yaml
from atalaia.audit import HashChainedAuditLog

cli = typer.Typer(help="Atalaia — Open-source watchdog for AI agents.")


@cli.command()
def run(host: str = "0.0.0.0", port: int = 4318) -> None:
    uvicorn.run("atalaia.server:app", host=host, port=port)


@cli.command()
def check(rules_file: Path = Path("rules/default.yaml")) -> None:
    data = yaml.safe_load(rules_file.read_text(encoding="utf-8"))
    assert "rules" in data and isinstance(data["rules"], list), "Campo 'rules' ausente."
    typer.echo(f"OK: {len(data['rules'])} regras válidas em {rules_file}")


@cli.command()
def audit(verify: bool = True) -> None:
    log = HashChainedAuditLog()
    if verify:
        ok = log.verify_chain()
        typer.echo("Integridade verificada: OK" if ok else "ALERTA: cadeia adulterada!")
        raise typer.Exit(code=0 if ok else 1)


@cli.command()
def eval(db: Path = Path(".atalaia/atalaia.db"), fail_on_critical: bool = True) -> None:
    conn = sqlite3.connect(db)
    crit = conn.execute("SELECT rule_id, reason FROM incidents WHERE severity='critical'").fetchall()
    conn.close()
    typer.echo(f"Incidentes críticos encontrados: {len(crit)}")
    for r, reason in crit:
        typer.echo(f" - [{r}] {reason}")
    if fail_on_critical and crit:
        raise typer.Exit(code=1)
