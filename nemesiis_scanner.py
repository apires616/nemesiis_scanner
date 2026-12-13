#!/usr/bin/env python3
# NemesIIS Scanner - Remote Fingerprinting
# Python 3.9+ - Standard Library Only

import argparse
import concurrent.futures
import functools
import http.client
import ipaddress
import json
import random
import re
import socket
import ssl
import string
import sys
import time
import warnings

from urllib.parse import quote, urljoin, urlsplit


VERSION = "3.2"

USER_AGENT = f"NemesIIS-Scanner/{VERSION}"

PROBES = [
    "/",
    "/robots.txt",
    "/WebResource.axd",
    "/Trace.axd",
]

MAX_BODY = 32768          # bytes lidos por resposta (assinaturas de corpo)
MAX_CIDR_HOSTS = 65536    # limite de IPs expandidos por CIDR
LOCATION_LIMIT = 150      # caracteres do Location exibidos
REDIRECT_PATH_SAFE = "/%:@!$&'()*+,;=-._~"

IIS_WINDOWS_HINT = {
    "10.0": "Windows Server 2016/2019/2022 (ou Windows 10/11)",
    "8.5": "Windows Server 2012 R2 (ou Windows 8.1)",
    "8.0": "Windows Server 2012 (ou Windows 8)",
    "7.5": "Windows Server 2008 R2 (ou Windows 7)",
    "7.0": "Windows Server 2008 (ou Windows Vista)",
    "6.0": "Windows Server 2003 / XP x64",
    "5.1": "Windows XP Professional",
    "5.0": "Windows 2000",
}

BODY_SIGNATURES = [
    ("ASP.NET Error Page",
     re.compile(r"server error in '[^']*' application", re.I)),
    ("ASP.NET Error Page",
     re.compile(r"version information:\s*microsoft \.net framework", re.I)),
    ("WebForms ViewState",
     re.compile(r"""name=["']__viewstate["']""", re.I)),
    ("IIS Error Page",
     re.compile(r"iis (?:web core|\d+(?:\.\d+)? detailed error)", re.I)),
    ("IIS Welcome Page",
     re.compile(r"<title>\s*(?:iis windows server|internet information services)", re.I)),
]


# ----------------------------------------------------------------------
# Utilitários
# ----------------------------------------------------------------------

def clean(value, limit=200):
    """Remove caracteres de controle (evita injeção de escape ANSI no
    terminal por parte de servidores hostis) e limita o tamanho."""
    value = str(value)
    value = "".join(c if c.isprintable() else "?" for c in value)
    return value[:limit]


def is_ip(value):
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def default_port(scheme):
    return 443 if scheme == "https" else 80


def schemes_for_port(port):
    if port == 80:
        return ["http"]

    if port == 443:
        return ["https"]

    return ["https", "http"]


def normalize_host(host):
    host = host.strip().rstrip(".")

    if not host:
        raise ValueError("Hostname vazio")

    if is_ip(host):
        return host.lower()

    try:
        host = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        raise ValueError(f"Hostname inválido: {host}")

    if not re.fullmatch(r"[a-z0-9_-]+(?:\.[a-z0-9_-]+)*", host):
        raise ValueError(f"Hostname inválido: {host}")

    return host


def parse_ports(value):
    ports = []

    for item in value.split(","):
        try:
            port = int(item.strip())
        except ValueError:
            raise ValueError(f"Porta inválida: {item}")

        if not 1 <= port <= 65535:
            raise ValueError(f"Porta fora do intervalo: {port}")

        if port not in ports:
            ports.append(port)

    return ports


def parse_resolve(values):
    mapping = {}

    for value in values:
        match = re.fullmatch(
            r"([^:\[\]]+):(?:(\d{1,5}):)?(\[[^\]]+\]|[^:]+)",
            value.strip()
        )

        if not match:
            raise ValueError(
                f"Formato inválido para --resolve: {value}"
            )

        host = normalize_host(match.group(1))

        port = (
            int(match.group(2))
            if match.group(2)
            else None
        )

        address = match.group(3).strip("[]")

        if not is_ip(address):
            raise ValueError(
                f"O destino de --resolve precisa ser um IP: {address}"
            )

        if port is not None and not 1 <= port <= 65535:
            raise ValueError("Porta inválida em --resolve")

        mapping[(host, port)] = address

    return mapping


# ----------------------------------------------------------------------
# Alvos
# ----------------------------------------------------------------------

def parse_target(target):
    """Retorna (host, scheme|None, port|None)."""
    raw = target.strip()

    if is_ip(raw):
        return normalize_host(raw), None, None

    has_scheme = "://" in raw
    parsed = urlsplit(raw if has_scheme else f"//{raw}")

    if has_scheme and parsed.scheme not in ("http", "https"):
        raise ValueError("Somente HTTP e HTTPS são suportados")

    if not parsed.hostname:
        raise ValueError("Hostname não identificado")

    if parsed.username or parsed.password:
        raise ValueError("Credenciais na URL não são permitidas")

    try:
        port = parsed.port
    except ValueError:
        raise ValueError("Porta inválida na URL")

    if port is not None and not 1 <= port <= 65535:
        raise ValueError("Porta inválida")

    scheme = parsed.scheme if has_scheme else None

    return normalize_host(parsed.hostname), scheme, port


def build_endpoint(host, port, scheme, resolve_map):
    # Sem --resolve, o hostname é usado normalmente e
    # socket.create_connection fará a resolução DNS.
    connect_host = resolve_map.get(
        (host, port),
        resolve_map.get((host, None), host)
    )

    host_header = f"[{host}]" if ":" in host else host

    if port != default_port(scheme):
        host_header += f":{port}"

    return {
        "scheme": scheme,
        "host": host,
        "port": port,
        "connect": connect_host,
        "host_header": host_header,
    }


def expand_target(item):
    """Expande CIDR (ex.: 10.0.0.0/24) em IPs individuais."""
    if "://" not in item and "/" in item:
        try:
            network = ipaddress.ip_network(item, strict=False)
        except ValueError:
            return [item]  # provavelmente host/caminho

        if network.num_addresses > MAX_CIDR_HOSTS:
            raise ValueError(
                f"CIDR muito grande ({network.num_addresses} IPs, "
                f"máximo {MAX_CIDR_HOSTS}): {item}"
            )

        hosts = list(network.hosts()) or list(network)

        return [str(address) for address in hosts]

    return [item]


def load_targets(args):
    raw = []

    if args.target:
        raw.append(args.target)

    if args.file:
        try:
            with open(args.file, "r", encoding="utf-8-sig") as file:
                for line in file:
                    line = line.split("#", 1)[0].strip()

                    if line:
                        raw.append(line)
        except OSError as exc:
            raise ValueError(f"Erro lendo arquivo: {exc}")

    if not raw:
        raise ValueError("Informe -t ou -f")

    targets = []

    for item in raw:
        targets.extend(expand_target(item))

    return list(dict.fromkeys(targets))


def prepare_jobs(targets, ports, resolve_map):
    jobs = []
    seen = set()

    for target in targets:
        try:
            host, scheme, port = parse_target(target)
        except ValueError as exc:
            print(f"[!] {target}: {exc}", file=sys.stderr)
            continue

        if scheme:
            combos = [(scheme, port or default_port(scheme))]

        elif port:
            combos = [(s, port) for s in schemes_for_port(port)]

        else:
            combos = [
                (s, p)
                for p in ports
                for s in schemes_for_port(p)
            ]

        for combo_scheme, combo_port in combos:
            key = (combo_scheme, host, combo_port)

            if key in seen:
                continue

            seen.add(key)

            jobs.append(
                build_endpoint(
                    host,
                    combo_port,
                    combo_scheme,
                    resolve_map
                )
            )

    return jobs


# ----------------------------------------------------------------------
# Rede
# ----------------------------------------------------------------------

@functools.lru_cache(maxsize=2)
def build_ssl_context(force_tls):
    context = ssl.create_default_context()

    if force_tls:
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE

        # Servidores IIS legados (2003/2008) só falam TLS 1.0/1.1 e
        # cifras antigas; relaxa o mínimo para ainda obter fingerprint.
        try:
            with warnings.catch_warnings():
                warnings.simplefilter("ignore")
                context.minimum_version = ssl.TLSVersion.TLSv1
            context.set_ciphers("ALL:@SECLEVEL=0")
        except (ssl.SSLError, ValueError, AttributeError):
            pass

    return context


def open_connection(endpoint, timeout, force_tls):
    raw_socket = socket.create_connection(
        (endpoint["connect"], endpoint["port"]),
        timeout=timeout
    )

    raw_socket.settimeout(timeout)

    if endpoint["scheme"] == "https":
        context = build_ssl_context(force_tls)

        server_name = (
            None if is_ip(endpoint["host"])
            else endpoint["host"]
        )

        try:
            raw_socket = context.wrap_socket(
                raw_socket,
                server_hostname=server_name
            )
        except Exception:
            raw_socket.close()
            raise

        raw_socket.settimeout(timeout)

    return raw_socket


def body_hints(body):
    text = body.decode("utf-8", "replace")
    hints = []

    for label, pattern in BODY_SIGNATURES:
        if label not in hints and pattern.search(text):
            hints.append(label)

    return hints


def make_request(endpoint, path, timeout, force_tls):
    sock = None

    try:
        deadline = time.monotonic() + (timeout * 2)

        sock = open_connection(
            endpoint,
            timeout,
            force_tls
        )

        request = (
            f"GET {path} HTTP/1.1\r\n"
            f"Host: {endpoint['host_header']}\r\n"
            f"User-Agent: {USER_AGENT}\r\n"
            "Accept: */*\r\n"
            "Accept-Encoding: identity\r\n"
            "Connection: close\r\n"
            "\r\n"
        )

        sock.sendall(request.encode("ascii"))

        response = http.client.HTTPResponse(sock)
        response.begin()

        # msg.items() preserva cabeçalhos repetidos (ex.: Set-Cookie)
        headers = {}

        for key, value in response.msg.items():
            headers.setdefault(key.lower(), []).append(value)

        body = bytearray()

        try:
            while (
                len(body) < MAX_BODY
                and time.monotonic() < deadline
            ):
                chunk = response.read(
                    min(4096, MAX_BODY - len(body))
                )

                if not chunk:
                    break

                body.extend(chunk)

        except (OSError, http.client.HTTPException):
            pass  # corpo parcial é suficiente

        return {
            "status": response.status,
            "reason": response.reason,
            "headers": headers,
            "body_hints": body_hints(bytes(body)),
        }

    except socket.timeout:
        return {"error": "Timeout"}

    except ssl.SSLCertVerificationError as exc:
        return {
            "error": f"TLS (certificado): {clean(exc)} "
                     "- tente --force-tls"
        }

    except ssl.SSLError as exc:
        return {"error": f"TLS: {clean(exc)}"}

    except ConnectionRefusedError:
        return {"error": "Connection refused"}

    except http.client.HTTPException as exc:
        return {
            "error": f"Resposta HTTP inválida: {clean(exc)}"
        }

    except OSError as exc:
        return {"error": clean(exc)}

    except Exception as exc:
        return {"error": clean(exc)}

    finally:
        if sock:
            try:
                sock.close()
            except Exception:
                pass


# ----------------------------------------------------------------------
# Fingerprint
# ----------------------------------------------------------------------

def random_aspx():
    name = "".join(
        random.choices(string.ascii_lowercase, k=10)
    )

    return f"/{name}.aspx"


def fingerprint(results):
    servers = set()
    powered = set()
    aspnet_headers = set()
    cookies = set()
    auth = set()
    hints = set()
    statuses = []

    flat = []

    for result in results:
        flat.extend(result.get("hops", []))
        flat.append(result)

    for result in flat:
        if "error" in result:
            continue

        headers = result["headers"]

        statuses.append(result["status"])

        servers.update(headers.get("server", []))
        powered.update(headers.get("x-powered-by", []))
        cookies.update(headers.get("set-cookie", []))
        auth.update(headers.get("www-authenticate", []))
        hints.update(result.get("body_hints", []))

        for name in ("x-aspnet-version", "x-aspnetmvc-version"):
            aspnet_headers.update(
                f"{name}: {value}"
                for value in headers.get(name, [])
            )

    server_text = " ".join(servers).lower()
    powered_text = " ".join(powered).lower()
    cookie_text = " ".join(cookies).lower()
    auth_text = " ".join(auth).lower()

    iis_versions = sorted(
        set(re.findall(r"microsoft-iis/(\d+\.\d+)", server_text))
    )

    iis = (
        "microsoft-iis" in server_text
        or "IIS Error Page" in hints
        or "IIS Welcome Page" in hints
    )

    aspnet_strong = (
        "asp.net" in powered_text
        or bool(aspnet_headers)
        or "ASP.NET Error Page" in hints
    )

    aspnet_weak = (
        any(
            marker in cookie_text
            for marker in (
                "asp.net_sessionid",
                ".aspxauth",
                "__requestverificationtoken",
            )
        )
        or "WebForms ViewState" in hints
    )

    indicators = []

    if iis:
        indicators.append("IIS")

    if aspnet_strong:
        indicators.append("ASP.NET")

    if aspnet_weak:
        indicators.append("ASP.NET Cookie/ViewState")

    if ".aspnetcore." in cookie_text:
        indicators.append("ASP.NET Core Cookie")

    if "kestrel" in server_text:
        indicators.append("Kestrel")

    if "ntlm" in auth_text or "negotiate" in auth_text:
        indicators.append("Windows Auth (NTLM/Negotiate)")

    indicators.extend(sorted(hints))

    if aspnet_strong:
        classification = "ASPNET_STRONG"

    elif aspnet_weak:
        classification = "POSSIBLE_ASPNET"

    elif iis:
        classification = "IIS_ONLY"

    elif statuses:
        classification = "HTTP_RESPONDED"

    else:
        classification = "NO_FINGERPRINT"

    return {
        "classification": classification,
        "indicators": list(dict.fromkeys(indicators)),
        "servers": sorted(servers),
        "powered": sorted(powered),
        "aspnet_headers": sorted(aspnet_headers),
        "iis_versions": iis_versions,
        "windows_hint": [
            IIS_WINDOWS_HINT[v]
            for v in iis_versions
            if v in IIS_WINDOWS_HINT
        ],
        "statuses": statuses,
    }


def resolve_redirect(current, current_path, location, resolve_map):
    """Resolve o Location. Só segue redirects para o MESMO host
    (scheme/porta podem mudar). Retorna ((endpoint, path), None) ou
    (None, motivo)."""
    base = f"{current['scheme']}://{current['host_header']}{current_path}"

    try:
        parsed = urlsplit(urljoin(base, location.strip()))

        if parsed.scheme not in ("http", "https"):
            return None, "esquema não suportado"

        if not parsed.hostname:
            return None, "Location inválido"

        host = normalize_host(parsed.hostname)
        port = parsed.port or default_port(parsed.scheme)

    except ValueError:
        return None, "Location inválido"

    if host != current["host"]:
        return None, "fora do escopo (outro host)"

    if not 1 <= port <= 65535:
        return None, "porta inválida"

    path = quote(parsed.path or "/", safe=REDIRECT_PATH_SAFE)

    if parsed.query:
        path += "?" + quote(
            parsed.query,
            safe=REDIRECT_PATH_SAFE + "?"
        )

    endpoint = build_endpoint(
        host,
        port,
        parsed.scheme,
        resolve_map
    )

    return (endpoint, path), None


def fetch(endpoint, path, timeout, force_tls, follow,
          max_redirects, resolve_map):
    hops = []
    visited = {(endpoint["scheme"], endpoint["host"],
                endpoint["port"], path)}

    current = endpoint
    current_path = path

    while True:
        result = make_request(
            current,
            current_path,
            timeout,
            force_tls
        )

        result["url"] = (
            f"{current['scheme']}://{current['host_header']}"
            f"{current_path}"
        )

        if "error" in result or not follow:
            break

        location = result["headers"].get("location")

        if not (300 <= result["status"] < 400 and location):
            break

        if len(hops) >= max_redirects:
            result["redirect_skipped"] = "limite de redirects"
            break

        target, reason = resolve_redirect(
            current,
            current_path,
            location[0],
            resolve_map
        )

        if target is None:
            result["redirect_skipped"] = reason
            break

        next_endpoint, next_path = target

        key = (
            next_endpoint["scheme"],
            next_endpoint["host"],
            next_endpoint["port"],
            next_path,
        )

        if key in visited:
            result["redirect_skipped"] = "loop de redirect"
            break

        visited.add(key)
        hops.append(result)

        current = next_endpoint
        current_path = next_path

    result["hops"] = hops

    return result


def scan_endpoint(endpoint, timeout, force_tls, follow=False,
                  max_redirects=3, resolve_map=None):
    resolve_map = resolve_map or {}

    # Caminho ASPX aleatório: teste benigno de resposta HTTP.
    paths = list(PROBES) + [random_aspx()]

    results = []

    for index, path in enumerate(paths):
        result = fetch(
            endpoint,
            path,
            timeout,
            force_tls,
            follow,
            max_redirects,
            resolve_map
        )

        result["path"] = path
        results.append(result)

        # Se o primeiro probe nem conecta, não gasta timeout
        # nos demais.
        if index == 0 and "error" in result and not result["hops"]:
            break

    return fingerprint(results), results


def run_scan(endpoint, timeout, force_tls, follow=False,
             max_redirects=3, resolve_map=None):
    started = time.monotonic()

    fingerprint_data, results = scan_endpoint(
        endpoint,
        timeout,
        force_tls,
        follow,
        max_redirects,
        resolve_map
    )

    elapsed = time.monotonic() - started

    return {
        "endpoint": endpoint,
        "fingerprint": fingerprint_data,
        "results": results,
        "elapsed": elapsed,
    }


# ----------------------------------------------------------------------
# Saída
# ----------------------------------------------------------------------

def describe_probe(item):
    hops = item.get("hops", [])

    if not hops:
        if "error" in item:
            return f"ERROR: {item['error']}"

        line = f"HTTP {item['status']}"

    else:
        steps = [str(hop["status"]) for hop in hops]

        steps.append(
            f"ERROR: {item['error']}" if "error" in item
            else str(item["status"])
        )

        line = (
            "HTTP " + " > ".join(steps)
            + f"  @ {clean(item['url'], 100)}"
        )

    if "error" not in item:
        location = item["headers"].get("location")

        if location and 300 <= item["status"] < 400:
            line += f" -> {clean(location[0], LOCATION_LIMIT)}"

        if item.get("redirect_skipped"):
            line += f"  [não seguido: {item['redirect_skipped']}]"

        if item.get("body_hints"):
            line += f"  [{', '.join(item['body_hints'])}]"

    return line


def print_result(result, verbose=False):
    endpoint = result["endpoint"]
    data = result["fingerprint"]

    label = (
        f"{endpoint['scheme']}://{endpoint['host']}:"
        f"{endpoint['port']}"
    )

    all_errors = all("error" in item for item in result["results"])

    if all_errors and not verbose:
        error = result["results"][0]["error"]
        print(f"[-] {label:<45} {error}")
        return

    print()
    print("=" * 68)
    print(f"TARGET: {label}")

    if endpoint["connect"] != endpoint["host"]:
        print(f"CONNECT: {endpoint['connect']}")

    print(f"CLASSIFICATION: {data['classification']}")
    print(f"TIME: {result['elapsed']:.2f}s")

    if data["indicators"]:
        print("INDICATORS: " + ", ".join(data["indicators"]))
    else:
        print("INDICATORS: None")

    if data["servers"]:
        print(
            "SERVER: "
            + " | ".join(clean(s) for s in data["servers"])
        )

    if data["powered"]:
        print(
            "X-POWERED-BY: "
            + " | ".join(clean(s) for s in data["powered"])
        )

    if data["aspnet_headers"]:
        print(
            "ASPNET: "
            + " | ".join(clean(s) for s in data["aspnet_headers"])
        )

    if data["windows_hint"]:
        print(
            "WINDOWS (estimado pelo IIS): "
            + " | ".join(data["windows_hint"])
        )

    print("-" * 68)

    for item in result["results"]:
        print(f"{item['path']:<28} {describe_probe(item)}")

    print("=" * 68)


def write_json(path, results):
    ordered = sorted(
        results,
        key=lambda r: (
            r["endpoint"]["host"],
            r["endpoint"]["port"],
            r["endpoint"]["scheme"],
        )
    )

    payload = {
        "scanner": USER_AGENT,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "results": [
            {
                "endpoint": r["endpoint"],
                "fingerprint": r["fingerprint"],
                "probes": r["results"],
                "elapsed": round(r["elapsed"], 3),
            }
            for r in ordered
        ],
    }

    with open(path, "w", encoding="utf-8") as file:
        json.dump(payload, file, indent=2, ensure_ascii=False)


# ----------------------------------------------------------------------
# Main
# ----------------------------------------------------------------------

def main():
    parser = argparse.ArgumentParser(
        description="NemesIIS Remote Fingerprinting Scanner"
    )

    parser.add_argument(
        "-t", "--target",
        help="IP, domínio, URL ou CIDR de destino"
    )

    parser.add_argument(
        "-f", "--file",
        help="Arquivo com lista de alvos (um por linha, # comenta)"
    )

    parser.add_argument(
        "-p", "--ports",
        default="80,443,8080,8443,8888",
        help="Portas separadas por vírgula"
    )

    parser.add_argument(
        "--timeout",
        type=float,
        default=5,
        help="Timeout por conexão em segundos"
    )

    parser.add_argument(
        "-w", "--workers",
        type=int,
        default=5,
        help="Quantidade de workers"
    )

    parser.add_argument(
        "--force-tls",
        action="store_true",
        help="Ignora validação do certificado e aceita TLS/cifras legadas"
    )

    parser.add_argument(
        "--resolve",
        action="append",
        default=[],
        metavar="HOST[:PORT]:IP",
        help="Força resolução do hostname para um IP"
    )

    parser.add_argument(
        "--follow",
        action="store_true",
        help="Segue redirects 3xx (somente para o mesmo host)"
    )

    parser.add_argument(
        "--max-redirects",
        type=int,
        default=3,
        help="Máximo de redirects seguidos com --follow (padrão: 3)"
    )

    parser.add_argument(
        "-o", "--json",
        metavar="ARQUIVO",
        help="Salva os resultados completos em JSON"
    )

    parser.add_argument(
        "-v", "--verbose",
        action="store_true",
        help="Mostra detalhes também dos endpoints sem resposta"
    )

    args = parser.parse_args()

    if args.timeout <= 0 or args.timeout > 120:
        parser.error("--timeout deve estar entre 0 e 120 segundos")

    if args.workers < 1 or args.workers > 50:
        parser.error("--workers deve estar entre 1 e 50")

    if args.max_redirects < 1 or args.max_redirects > 10:
        parser.error("--max-redirects deve estar entre 1 e 10")

    try:
        ports = parse_ports(args.ports)
        targets = load_targets(args)
        resolve_map = parse_resolve(args.resolve)

        jobs = prepare_jobs(
            targets,
            ports,
            resolve_map
        )

    except ValueError as exc:
        parser.error(str(exc))

    if not jobs:
        print("[!] Nenhum endpoint válido para analisar.")
        return 1

    print()
    print(f" NemesIIS Scanner v{VERSION}")
    print(" Remote Fingerprinting")
    print("-" * 68)
    print(f"Targets: {len(targets)}")
    print(f"Endpoints: {len(jobs)}")
    print(f"Workers: {args.workers}")
    print(f"Timeout: {args.timeout}s")
    print(f"Force TLS: {args.force_tls}")
    print(
        f"Follow: {args.follow}"
        + (f" (máx {args.max_redirects})" if args.follow else "")
    )
    print("-" * 68)

    started = time.monotonic()
    completed = 0
    collected = []

    with concurrent.futures.ThreadPoolExecutor(
        max_workers=args.workers
    ) as executor:

        futures = {
            executor.submit(
                run_scan,
                endpoint,
                args.timeout,
                args.force_tls,
                args.follow,
                args.max_redirects,
                resolve_map
            ): endpoint
            for endpoint in jobs
        }

        try:
            for future in concurrent.futures.as_completed(futures):
                endpoint = futures[future]
                completed += 1

                try:
                    result = future.result()
                    collected.append(result)
                    print_result(result, args.verbose)

                except Exception as exc:
                    print()
                    print(
                        f"[!] Erro em {endpoint['host']}:"
                        f"{endpoint['port']}: {clean(exc)}"
                    )

                print(
                    f"[PROGRESSO] {completed}/{len(jobs)} endpoints",
                    file=sys.stderr
                )

        except KeyboardInterrupt:
            for future in futures:
                future.cancel()

            executor.shutdown(wait=False, cancel_futures=True)

            if args.json and collected:
                write_json(args.json, collected)
                print(
                    f"\n[+] Resultados parciais salvos em {args.json}"
                )

            raise

    print()
    print("-" * 68)
    print(f"Finalizado em {time.monotonic() - started:.2f}s")
    print("-" * 68)

    if args.json:
        try:
            write_json(args.json, collected)
            print(f"[+] JSON salvo em {args.json}")
        except OSError as exc:
            print(f"[!] Erro salvando JSON: {exc}")

    print(
        "\n[!] Fingerprinting não confirma vulnerabilidade, "
        "explorabilidade ou estado de patch."
    )

    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        print("\n[!] Execução interrompida pelo usuário.")
        sys.exit(130)
