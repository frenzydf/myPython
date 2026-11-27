#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import json
import shutil
import argparse
from pathlib import Path
import boto3
import pandas as pd
from datetime import datetime
from botocore.config import Config

# ============================================================
# CONFIGURACION
# ============================================================

REGION = "us-east-1"

PROFILE_SECURITY = "security"

ACCOUNT_PROFILES = [
    "vpc1",
    "vpc2"
]

def get_required_env(name):
    """Obtiene una variable de entorno obligatoria o termina con error claro."""
    value = os.environ.get(name, "").strip()
    if not value:
        raise SystemExit(
            f"Variable de entorno requerida no definida: {name}"
        )
    return value


EXCEL_FILE = get_required_env("EXCEL_FILE")

BUCKET_NAME = get_required_env("BUCKET_NAME")

S3_BASE_PATH = get_required_env("S3_BASE_PATH").strip("/")

BASE_DIR = Path(__file__).resolve().parent

REPORT_NAME = "securityhub_findings"

NOW = datetime.now()

TIMESTAMP = NOW.strftime("%Y%m%d_%H%M%S")

# Archivos genericos en la raiz (se sobrescriben en cada ejecucion).
OUTPUT_FILE = BASE_DIR / f"{REPORT_NAME}.txt"
EXCEL_OUTPUT_FILE = BASE_DIR / f"{REPORT_NAME}.xlsx"

# Copias historicas: securityhub_findings/AAAA/MM/<nombre>_<timestamp>.<ext>
ARCHIVE_DIR = (
    BASE_DIR / REPORT_NAME / NOW.strftime("%Y") / NOW.strftime("%m")
)

ARCHIVE_OUTPUT_FILE = ARCHIVE_DIR / f"{REPORT_NAME}_{TIMESTAMP}.txt"
ARCHIVE_EXCEL_FILE = ARCHIVE_DIR / f"{REPORT_NAME}_{TIMESTAMP}.xlsx"


def parse_args():

    parser = argparse.ArgumentParser(
        description="Reporte de hallazgos de Security Hub"
    )

    parser.add_argument(
        "--excel",
        action="store_true",
        help="Genera tambien el archivo Excel (Hallazgos y Resumen)"
    )

    return parser.parse_args()

# ============================================================
# SESIONES AWS
# ============================================================

security_session = boto3.Session(
    profile_name=PROFILE_SECURITY,
    region_name=REGION
)

s3_client = security_session.client(
    "s3",
    config=Config(
        retries={
            "max_attempts": 10
        }
    )
)

# ============================================================
# EXCEL
# ============================================================

def load_controls():

    df = pd.read_excel(EXCEL_FILE)

    controls = []

    for value in df.iloc[:, 0].dropna():

        value = str(value).strip()

        match = re.match(
            r"^([A-Za-z0-9\.-]+)\s+-\s+(.*)$",
            value
        )

        if not match:
            continue

        controls.append({
            "id": match.group(1).strip(),
            "title": match.group(2).strip()
        })

    return controls


# ============================================================
# S3
# ============================================================

def get_latest_json_files():

    # Archivo fijo para pruebas.
    test_filename = "control_status_VPC1_20260901_120555.json"
    test_key = f"{S3_BASE_PATH}/2026/09/01/{test_filename}"

    return {
        "VPC1": {
            "time": "120555",
            "key": test_key
        }
    }

def load_json_from_s3(key):

    response = s3_client.get_object(
        Bucket=BUCKET_NAME,
        Key=key
    )

    body = response["Body"].read()

    return json.loads(body)


# ============================================================
# CONTROLES
# ============================================================

def extract_standard_name(arn):

    marker = ":subscription/"

    if marker not in arn:
        return None

    return arn.split(marker)[1]


def build_control_catalog():

    latest_files = get_latest_json_files()

    catalog = {}

    for account, data in latest_files.items():

        print(
            f"Cargando JSON {account}: "
            f"{data['key']}"
        )

        document = load_json_from_s3(
            data["key"]
        )

        controls = document.get(
            "Controls",
            {}
        )

        for control_id, control_data in controls.items():

            if control_id not in catalog:

                catalog[control_id] = control_data

    return catalog


# ============================================================
# SECURITY HUB
# ============================================================

def query_findings(profile, generator_id):

    print(
        f"Profile={profile} "
        f"GeneratorId={generator_id}"
    )

    session = boto3.Session(
        profile_name=profile,
        region_name=REGION
    )

    client = session.client(
        "securityhub"
    )

    paginator = client.get_paginator(
        "get_findings"
    )

    filters = {

        "GeneratorId": [
            {
                "Value": generator_id,
                "Comparison": "EQUALS"
            }
        ],

        "ComplianceStatus": [
            {
                "Value": "FAILED",
                "Comparison": "EQUALS"
            }
        ],

        "WorkflowStatus": [
            {
                "Value": "NEW",
                "Comparison": "EQUALS"
            }
        ]
    }

    findings = []

    for page in paginator.paginate(
        Filters=filters
    ):
        findings.extend(
            page.get("Findings", [])
        )

    return findings


# ============================================================
# TAGS
# ============================================================

def get_tags(resource):

    tags = resource.get(
        "Tags",
        {}
    )

    entorno = tags.get(
        "Entorno",
        "None"
    )

    grupo = tags.get(
        "Grupo",
        "None"
    )

    if not entorno:
        entorno = "None"

    if not grupo:
        grupo = "None"

    return entorno, grupo


# ============================================================
# GENERACION REPORTE
# ============================================================

def write_results(
    file_handle,
    control_id,
    title,
    findings,
    rows=None
):

    header = (
        f"{control_id} - {title}"
    )

    print("\n" + header)

    file_handle.write(
        header + "\n\n"
    )

    total = 0

    for finding in findings:

        account_id = finding.get(
            "AwsAccountId",
            "None"
        )

        product_fields = finding.get(
            "ProductFields",
            {}
        )

        control = product_fields.get(
            "ControlId",
            control_id
        )

        resources = finding.get(
            "Resources",
            []
        )

        resource_id = "None"
        entorno = "None"
        grupo = "None"

        if resources:

            resource = resources[0]

            resource_id = resource.get(
                "Id",
                "None"
            )

            entorno, grupo = (
                get_tags(resource)
            )

        line = (
            f"{account_id},"
            f"{control},"
            f"{resource_id},"
            f"{entorno},"
            f"{grupo}"
        )

        print(line)

        file_handle.write(
            line + "\n"
        )

        if rows is not None:
            rows.append({
                "Control": control_id,
                "Título": title,
                "AccountId": account_id,
                "ResourceId": resource_id,
                "Entorno": entorno,
                "Grupo": grupo
            })

        total += 1

    total_line = (
        f"Total findings: {total}"
    )

    print(total_line)

    file_handle.write(
        "\n" +
        total_line +
        "\n\n"
    )

    return total


# ============================================================
# MAIN
# ============================================================

def main():

    args = parse_args()

    print(
        "Cargando controles..."
    )

    controls = load_controls()

    print(
        f"Controles encontrados: "
        f"{len(controls)}"
    )

    print(
        "Construyendo catálogo..."
    )

    control_catalog = (
        build_control_catalog()
    )

    rows = []
    summary = []

    with open(
        OUTPUT_FILE,
        "w",
        encoding="utf-8"
    ) as report:

        for item in controls:

            control_id = item["id"]
            title = item["title"]

            control_data = (
                control_catalog.get(
                    control_id
                )
            )

            if not control_data:

                report.write(
                    f"{control_id} - {title}\n\n"
                )

                report.write(
                    "No encontrado en JSON\n\n"
                )

                summary.append({
                    "Control": control_id,
                    "Título": title,
                    "Total hallazgos": 0,
                    "Estado": "No encontrado en JSON"
                })

                continue

            standard_arn = (
                control_data.get(
                    "standard"
                )
            )

            standard_name = (
                extract_standard_name(
                    standard_arn
                )
            )

            if not standard_name:

                report.write(
                    f"{control_id} - {title}\n\n"
                )

                report.write(
                    "No fue posible extraer standard\n\n"
                )

                summary.append({
                    "Control": control_id,
                    "Título": title,
                    "Total hallazgos": 0,
                    "Estado": "No fue posible extraer standard"
                })

                continue

            generator_id = (
                f"{standard_name}/"
                f"{control_id}"
            )

            merged_findings = []

            for profile in ACCOUNT_PROFILES:

                try:

                    findings = query_findings(
                        profile,
                        generator_id
                    )

                    merged_findings.extend(
                        findings
                    )

                except Exception as e:

                    print(
                        f"ERROR {profile}: {e}"
                    )

            total = write_results(
                report,
                control_id,
                title,
                merged_findings,
                rows
            )

            summary.append({
                "Control": control_id,
                "Título": title,
                "Total hallazgos": total,
                "Estado": "Con hallazgos" if total else "Sin hallazgos"
            })

    ARCHIVE_DIR.mkdir(parents=True, exist_ok=True)

    shutil.copy2(OUTPUT_FILE, ARCHIVE_OUTPUT_FILE)

    if args.excel:

        columns = [
            "Control", "Título", "AccountId",
            "ResourceId", "Entorno", "Grupo"
        ]

        with pd.ExcelWriter(
            EXCEL_OUTPUT_FILE,
            engine="openpyxl"
        ) as writer:

            pd.DataFrame(
                rows, columns=columns
            ).to_excel(
                writer,
                sheet_name="Hallazgos",
                index=False
            )

            pd.DataFrame(
                summary
            ).to_excel(
                writer,
                sheet_name="Resumen",
                index=False
            )

        shutil.copy2(EXCEL_OUTPUT_FILE, ARCHIVE_EXCEL_FILE)

    print("\n")
    print("=" * 60)
    print(
        f"Archivo generado: "
        f"{OUTPUT_FILE}"
    )
    print(
        f"Copia historica: "
        f"{ARCHIVE_OUTPUT_FILE}"
    )

    if args.excel:

        print(
            f"Excel generado: "
            f"{EXCEL_OUTPUT_FILE}"
        )

        print(
            f"Copia historica Excel: "
            f"{ARCHIVE_EXCEL_FILE}"
        )
    print("=" * 60)


if __name__ == "__main__":
    main()