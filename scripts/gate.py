"""Gate de segurança: lê os relatórios dos scanners, aplica a política e decide.

Saída 0 = aprovado. Saída 1 = reprovado (achado bloqueante OU falha operacional).
Uso: python scripts/gate.py --reports reports --policy security/policy.yml --exceptions security/exceptions.yml
"""
import argparse
import datetime
import json
import os
import sys

import yaml


class FalhaOperacional(Exception):
    """A ferramenta não produziu um resultado válido. Nunca é tratada como 'sem achados'."""


def carregar_json(caminho):
    if not os.path.exists(caminho):
        raise FalhaOperacional(f"relatório ausente: {os.path.basename(caminho)}")
    try:
        with open(caminho, encoding="utf-8") as f:
            return json.load(f)
    except json.JSONDecodeError as e:
        raise FalhaOperacional(f"relatório inválido ({os.path.basename(caminho)}): {e}")


# ---------- Leitores: cada um valida o relatório e devolve achados normalizados ----------
# Achado = {"id": chave usada nas exceções, "severidade": ..., "descricao": ...}

def ler_secrets(d):
    dados = carregar_json(os.path.join(d, "gitleaks.json"))
    if not isinstance(dados, list):
        raise FalhaOperacional("gitleaks.json não é uma lista")
    return [{"id": a["Fingerprint"], "severidade": "SECRET",
             "descricao": f'{a["RuleID"]} em {a["File"]}:{a["StartLine"]} (commit {a["Commit"][:7]})'}
            for a in dados]


def ler_sca(d):
    dados = carregar_json(os.path.join(d, "trivy-sca.json"))
    resultados = dados.get("Results") or []
    pacotes = sum(len(r.get("Packages") or []) for r in resultados)
    if pacotes == 0:
        raise FalhaOperacional("Trivy SCA não identificou nenhuma dependência (manifesto não lido?)")
    return [{"id": f'{v["PkgName"]}:{v["VulnerabilityID"]}', "severidade": v["Severity"],
             "descricao": f'{v["PkgName"]} {v["InstalledVersion"]} -> corrigido em {v.get("FixedVersion") or "?"}'}
            for r in resultados for v in (r.get("Vulnerabilities") or [])]


def ler_iac(d):
    dados = carregar_json(os.path.join(d, "trivy-iac.json"))
    resultados = [r for r in (dados.get("Results") or []) if r.get("Class") == "config"]
    if not any(r.get("Target", "").endswith("Dockerfile") for r in resultados):
        raise FalhaOperacional("Trivy IaC não analisou o Dockerfile")
    return [{"id": m["ID"], "severidade": m["Severity"], "descricao": f'{r["Target"]}: {m["Title"]}'}
            for r in resultados for m in (r.get("Misconfigurations") or []) if m.get("Status") == "FAIL"]


def ler_sast(d):
    dados = carregar_json(os.path.join(d, "semgrep.json"))
    if dados.get("errors"):
        raise FalhaOperacional(f'Semgrep reportou erros: {dados["errors"][0].get("message", "")[:120]}')
    if not dados.get("paths", {}).get("scanned"):
        raise FalhaOperacional("Semgrep não analisou nenhum arquivo")
    achados = []
    for r in dados.get("results", []):
        regra = r["check_id"].split(".")[-1]
        achados.append({"id": f'{regra}:{r["path"]}', "severidade": r["extra"]["severity"],
                        "descricao": f'{regra} em {r["path"]}:{r["start"]["line"]}'})
    return achados


def ler_dast(d):
    caminho_codigo = os.path.join(d, "zap-exit-code.txt")
    if not os.path.exists(caminho_codigo):
        raise FalhaOperacional("zap-exit-code.txt ausente (o ZAP não chegou a rodar)")
    codigo = open(caminho_codigo).read().strip()
    if codigo not in ("0", "1", "2"):
        raise FalhaOperacional(f"ZAP terminou com código {codigo} (erro de execução)")
    dados = carregar_json(os.path.join(d, "zap.json"))
    sites = dados.get("site") or []
    if not sites:
        raise FalhaOperacional("ZAP não registrou nenhum site (não alcançou a aplicação)")
    riscos = {"0": "INFO", "1": "LOW", "2": "MEDIUM", "3": "HIGH"}
    return [{"id": a["pluginid"], "severidade": riscos[a["riskcode"]],
             "descricao": f'{a["name"]} ({a["count"]} ocorrências)'}
            for s in sites for a in s.get("alerts", [])]


LEITORES = {"secrets": ler_secrets, "sca": ler_sca, "iac": ler_iac, "sast": ler_sast, "dast": ler_dast}


# ---------- Exceções ----------

def carregar_excecoes(caminho, hoje):
    with open(caminho, encoding="utf-8") as f:
        lista = (yaml.safe_load(f) or {}).get("excecoes") or []
    validas, vencidas = {}, []
    obrigatorios = ("id", "categoria", "alvo", "justificativa", "risco_residual", "revisar_ate")
    for e in lista:
        faltando = [c for c in obrigatorios if not e.get(c)]
        if faltando:
            sys.exit(f"Exceção {e.get('id', '?')} incompleta, faltam: {faltando}")
        if datetime.date.fromisoformat(str(e["revisar_ate"])) < hoje:
            vencidas.append(e["id"])  # exceção vencida não vale mais: o achado volta a bloquear
            continue
        validas[(e["categoria"], e["alvo"])] = e["id"]
    return validas, vencidas


# ---------- Decisão ----------

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--reports", default="reports")
    p.add_argument("--policy", default="security/policy.yml")
    p.add_argument("--exceptions", default="security/exceptions.yml")
    p.add_argument("--hoje", default=None, help="data AAAA-MM-DD (só para testes)")
    args = p.parse_args()

    hoje = datetime.date.fromisoformat(args.hoje) if args.hoje else datetime.date.today()
    with open(args.policy, encoding="utf-8") as f:
        politica = yaml.safe_load(f)["bloquear"]
    excecoes, vencidas = carregar_excecoes(args.exceptions, hoje)

    linhas, reprovado = [], False
    for categoria, ler in LEITORES.items():
        try:
            achados = ler(args.reports)
        except FalhaOperacional as e:
            linhas.append(f"| {categoria} | FALHA OPERACIONAL | {e} | **REPROVA** |")
            reprovado = True
            continue
        if not achados:
            linhas.append(f"| {categoria} | análise válida | nenhum achado | ok |")
        for a in achados:
            bloqueia = a["severidade"] in politica[categoria]
            exc = excecoes.get((categoria, a["id"]))
            if bloqueia and exc:
                decisao = f"aceito por {exc}"
            elif bloqueia:
                decisao = "**BLOQUEIA**"
                reprovado = True
            else:
                decisao = "abaixo do limite"
            linhas.append(f'| {categoria} | {a["severidade"]} | {a["descricao"]} `{a["id"]}` | {decisao} |')

    saida = ["## Resultado do gate de segurança", "",
             "| Categoria | Severidade | Achado | Decisão |", "|---|---|---|---|", *linhas, ""]
    if vencidas:
        saida.append(f"Exceções vencidas (ignoradas): {', '.join(vencidas)}")
    saida.append(f"**Decisão final: {'REPROVADO' if reprovado else 'APROVADO'}**")
    texto = "\n".join(saida)
    print(texto)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(texto + "\n")
    sys.exit(1 if reprovado else 0)


if __name__ == "__main__":
    main()
