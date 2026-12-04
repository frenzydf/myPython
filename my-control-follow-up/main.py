#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import re
import json
import shutil
import tempfile
from copy import copy
import argparse
from pathlib import Path
import boto3
import pandas as pd
from openpyxl import Workbook, load_workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.chart import BarChart, PieChart, Reference
from openpyxl.chart.axis import ChartLines
from openpyxl.chart.series import DataPoint
from openpyxl.chart.shapes import GraphicalProperties
from openpyxl.drawing.line import LineProperties
from openpyxl.utils import get_column_letter
from openpyxl.utils.cell import range_boundaries
from datetime import datetime, timedelta, timezone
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

# Archivo generico en la raiz (se sobrescribe en cada ejecucion).
OUTPUT_FILE = BASE_DIR / f"{REPORT_NAME}.txt"

# Copia historica: securityhub_findings/AAAA/MM/<nombre>_<timestamp>.txt
ARCHIVE_DIR = (
    BASE_DIR / REPORT_NAME / NOW.strftime("%Y") / NOW.strftime("%m")
)

ARCHIVE_OUTPUT_FILE = ARCHIVE_DIR / f"{REPORT_NAME}_{TIMESTAMP}.txt"

# Reporte SecOps (Excel). Cuentas con JSON en el bucket y su hoja en el Excel.
SECOPS_PREFIX = "SecurityHub - SecOps - "
SECOPS_ACCOUNTS = ["VPC1", "VPC2", "Security"]
LOOKBACK_DAYS = 7
FINDINGS_SHEET = "Findings FollowUp"
SUMMARY_SHEET = "Resumen FollowUp"
OVERVIEW_SHEET = "SBL General"
POSTURE_SHEET = "Postura de Seguridad"
POSTURE_ACCOUNTS = ["VPC1", "VPC2"]


def get_secops_output_dir():
    """Carpeta destino en OneDrive (SECOPS_REPORT_DIR o OneDrive\\Report SecurityHub)."""

    custom = os.environ.get("SECOPS_REPORT_DIR", "").strip()

    if custom:
        return Path(custom)

    return Path(get_required_env("OneDrive")) / "Report SecurityHub"


def parse_args():

    parser = argparse.ArgumentParser(
        description="Reporte de hallazgos de Security Hub"
    )

    parser.add_argument(
        "--excel",
        action="store_true",
        help="Actualiza el Excel SecOps con los datos mas recientes y lo guarda en OneDrive"
    )

    parser.add_argument(
        "--critical-high",
        action="store_true",
        help="Genera un libro nuevo con los hallazgos Critical/High por cuenta"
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

JSON_NAME_RE = re.compile(
    r"control_status_(?P<account>[A-Za-z0-9]+)_"
    r"(?P<date>\d{8})_(?P<time>\d{6})\.json$"
)


def get_latest_json_files():
    """Ultimo JSON de cada cuenta en el bucket (fechas del bucket en UTC)."""

    latest = {}

    today = datetime.now(timezone.utc)

    for offset in range(LOOKBACK_DAYS + 1):

        day = today - timedelta(days=offset)

        prefix = f"{S3_BASE_PATH}/{day:%Y/%m/%d}/"

        paginator = s3_client.get_paginator("list_objects_v2")

        for page in paginator.paginate(
            Bucket=BUCKET_NAME,
            Prefix=prefix
        ):
            for obj in page.get("Contents", []):

                match = JSON_NAME_RE.search(obj["Key"])

                if not match:
                    continue

                account = next(
                    (
                        a for a in SECOPS_ACCOUNTS
                        if a.lower() == match.group("account").lower()
                    ),
                    None
                )

                if not account:
                    continue

                stamp = match.group("date") + match.group("time")

                if account not in latest or stamp > latest[account]["stamp"]:
                    latest[account] = {
                        "stamp": stamp,
                        "time": match.group("time"),
                        "key": obj["Key"]
                    }

        # Se recorre hacia atras hasta encontrar todas las cuentas
        # o agotar LOOKBACK_DAYS (Security puede no existir en el bucket).
        if all(a in latest for a in SECOPS_ACCOUNTS):
            break

    return {a: latest[a] for a in SECOPS_ACCOUNTS if a in latest}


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


def load_documents(latest_files):

    documents = {}

    for account, data in latest_files.items():

        print(
            f"Cargando JSON {account}: "
            f"{data['key']}"
        )

        documents[account] = load_json_from_s3(
            data["key"]
        )

    return documents


def build_control_catalog(documents):

    catalog = {}

    for account, document in documents.items():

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
# EXCEL SECOPS
# ============================================================

def latest_secops_base_file():
    """
    Excel base local (carpeta del script) mas reciente. Acepta los nombres
    'ddmmyyyy' y 'ddmmyyyy_HHMM' (con o sin sufijo ' (n)').
    """

    candidates = []

    for path in BASE_DIR.glob(f"{SECOPS_PREFIX}*.xlsx"):

        stamp = re.sub(r"\s*\(\d+\)$", "", path.stem[len(SECOPS_PREFIX):])

        for fmt in ("%d%m%Y_%H%M", "%d%m%Y"):
            try:
                candidates.append(
                    (datetime.strptime(stamp, fmt), path.stat().st_mtime, path)
                )
                break
            except ValueError:
                continue

    if not candidates:
        raise SystemExit(
            f"No se encontro Excel base '{SECOPS_PREFIX}ddmmyyyy[_HHMM].xlsx' en {BASE_DIR}"
        )

    return max(candidates)[2]


def control_row_values(control):
    """Control Status, Failed y Passed a partir del JSON."""

    results = control.get("results")

    if control.get("status", "").upper() == "DISABLED":
        return "Disabled", 0, 0

    if not results:
        return "No Data", 0, 0

    status = str(
        results.get("ComplianceStatus", "No Data")
    ).strip()

    return (
        status.title() if status else "No Data",
        results.get("failed", 0),
        results.get("passed", 0)
    )


def find_table(ws):

    table = next(iter(ws.tables.values()), None)

    if table is None:
        raise SystemExit(f"La hoja {ws.title} no tiene una tabla de Excel")

    return table


def sheet_headers(ws, row=1):

    return {
        cell.value: cell.column
        for cell in ws[row]
        if cell.value
    }


def table_ids(ws):
    """IDs de la tabla de una hoja, en orden y sin duplicados."""

    table = find_table(ws)

    _, min_row, _, max_row = range_boundaries(table.ref)

    col_id = sheet_headers(ws, min_row)["ID"]

    ids = []

    for row in range(min_row + 1, max_row + 1):

        value = ws.cell(row=row, column=col_id).value

        if value is not None and str(value).strip() not in ids:
            ids.append(str(value).strip())

    return ids


def normalize_table_sheet(ws, ids, build_new_row, transform=None):
    """
    Reescribe la tabla de la hoja para que tenga exactamente los IDs
    indicados, en ese orden y sin duplicados. Las filas existentes se
    conservan tal cual (primera aparicion); las faltantes se crean con
    build_new_row(id) usando el formato de la primera fila de datos.
    transform(values) permite ajustar los valores de cada fila.
    Devuelve (duplicados_eliminados, agregados).
    """

    table = find_table(ws)

    min_col, min_row, max_col, max_row = range_boundaries(table.ref)

    columns = range(min_col, max_col + 1)

    col_id = sheet_headers(ws, min_row)["ID"]

    template_styles = [
        copy(ws.cell(row=min_row + 1, column=c)._style)
        for c in columns
    ]

    existing = {}
    duplicates = 0

    for row in range(min_row + 1, max_row + 1):

        value = ws.cell(row=row, column=col_id).value

        if value is None:
            continue

        key = str(value).strip()

        if key in existing:
            duplicates += 1
            continue

        existing[key] = [
            (
                ws.cell(row=row, column=c).value,
                copy(ws.cell(row=row, column=c)._style)
            )
            for c in columns
        ]

    data = []
    added = 0

    for control_id in ids:

        if control_id in existing:
            row_cells = existing[control_id]
        else:
            row_cells = list(
                zip(build_new_row(control_id), template_styles)
            )
            added += 1

        if transform:
            values = transform([v for v, _ in row_cells])
            row_cells = [
                (v, s) for v, (_, s) in zip(values, row_cells)
            ]

        data.append(row_cells)

    last_row = min_row + len(data)

    # Limpia el area anterior y escribe las filas normalizadas.
    for row in range(min_row + 1, max(max_row, last_row) + 1):
        for c in columns:
            ws.cell(row=row, column=c).value = None

    for offset, row_cells in enumerate(data, start=1):
        for c, (value, style) in zip(columns, row_cells):
            cell = ws.cell(row=min_row + offset, column=c)
            cell.value = value
            cell._style = style

    table.ref = (
        f"{get_column_letter(min_col)}{min_row}:"
        f"{get_column_letter(max_col)}{last_row}"
    )

    if table.autoFilter:
        table.autoFilter.ref = table.ref

    return duplicates, added


def template_row(ws):
    """Valores de la primera fila de datos de la tabla (formulas incluidas)."""

    table = find_table(ws)

    min_col, min_row, max_col, _ = range_boundaries(table.ref)

    return [
        ws.cell(row=min_row + 1, column=c).value
        for c in range(min_col, max_col + 1)
    ]


def wrap_iferror(value):
    """Envuelve una formula en IFERROR (SI.ERROR) con resultado "N/A"."""

    if not isinstance(value, str) or not value.startswith("="):
        return value

    if value.upper().startswith("=IFERROR("):
        return value

    return f'=IFERROR({value[1:]},"N/A")'


def update_account_sheet(ws, controls):
    """Actualiza Control Status, Failed y Passed desde el JSON."""

    table = find_table(ws)

    _, min_row, _, max_row = range_boundaries(table.ref)

    headers = sheet_headers(ws, min_row)

    updated = 0

    for row in range(min_row + 1, max_row + 1):

        control_id = ws.cell(row=row, column=headers["ID"]).value

        control = controls.get(str(control_id).strip())

        if not control:
            continue

        status, failed, passed = control_row_values(control)

        ws.cell(row=row, column=headers["Control Status"], value=status)
        ws.cell(row=row, column=headers["Failed checks"], value=failed)
        ws.cell(row=row, column=headers["Passed checks"], value=passed)

        updated += 1

    return updated


def collect_control_info(wb, documents):
    """Title y Severity por ID, desde los JSON y las hojas de cuentas."""

    info = {}

    for document in documents.values():
        for control_id, control in document.get("Controls", {}).items():
            info.setdefault(control_id, {
                "Title": control.get("title"),
                "Severity": str(control.get("severity", "")).title()
            })

    for account in SECOPS_ACCOUNTS:

        if account not in wb.sheetnames:
            continue

        ws = wb[account]

        table = find_table(ws)

        _, min_row, _, max_row = range_boundaries(table.ref)

        headers = sheet_headers(ws, min_row)

        for row in range(min_row + 1, max_row + 1):

            control_id = ws.cell(row=row, column=headers["ID"]).value

            if control_id is None:
                continue

            info.setdefault(str(control_id).strip(), {
                "Title": ws.cell(row=row, column=headers["Title"]).value,
                "Severity": ws.cell(row=row, column=headers["Severity"]).value
            })

    return info


def sync_control_ids(wb, documents):
    """
    Deja el mismo listado de IDs (sin duplicados) en las hojas de cuentas
    y en SBL General: union de los IDs de las hojas y de los JSON.
    """

    ids = []

    for account in SECOPS_ACCOUNTS:
        if account in wb.sheetnames:
            ids.extend(i for i in table_ids(wb[account]) if i not in ids)

    for document in documents.values():
        ids.extend(
            i for i in document.get("Controls", {}) if i not in ids
        )

    info = collect_control_info(wb, documents)

    for account in SECOPS_ACCOUNTS:

        if account not in wb.sheetnames:
            continue

        ws = wb[account]

        headers = list(sheet_headers(ws).keys())

        template = dict(zip(headers, template_row(ws)))

        def build_account_row(control_id, headers=headers, template=template):

            values = {
                "ID": control_id,
                "Title": info.get(control_id, {}).get("Title"),
                "Control Status": "No Data",
                "Severity": info.get(control_id, {}).get("Severity"),
                "Failed checks": 0,
                "Passed checks": 0,
                "Cloud provider": "AWS",
                "Total checks": template.get("Total checks")
            }

            return [values.get(h) for h in headers]

        duplicates, added = normalize_table_sheet(
            ws, ids, build_account_row
        )

        print(
            f"Hoja {account}: {duplicates} duplicados eliminados, "
            f"{added} controles agregados"
        )

    if OVERVIEW_SHEET in wb.sheetnames:

        ws = wb[OVERVIEW_SHEET]

        template = template_row(ws)

        col_id = list(sheet_headers(ws).keys()).index("ID")

        def build_overview_row(control_id):
            values = list(template)
            values[col_id] = control_id
            return values

        def wrap_row(values):
            return [wrap_iferror(v) for v in values]

        duplicates, added = normalize_table_sheet(
            ws, ids, build_overview_row, transform=wrap_row
        )

        print(
            f"Hoja {OVERVIEW_SHEET}: {duplicates} duplicados eliminados, "
            f"{added} controles agregados"
        )

    return ids


# ============================================================
# HOJA DE GRAFICOS (POSTURA DE SEGURIDAD)
# ============================================================

POSTURE_RESULTS = ["Failed", "No Data", "Passed"]
POSTURE_SEVERITIES = ["Critical", "High", "Low", "Medium"]
POSTURE_COLORS = {
    "Failed": "FF0000",
    "No Data": "2F9BD7",
    "Passed": "33CC33"
}

HEADER_FILL = PatternFill("solid", fgColor="1F4E78")
SCORE_FILL = PatternFill("solid", fgColor="BDD7EE")
TITLE_FILL = PatternFill("solid", fgColor="DDEBF7")
THIN = Side(style="thin", color="1F4E78")


def parse_score(value):
    """'78%' -> 0.78; None si no es valido."""

    try:
        return float(str(value).strip().rstrip("%")) / 100
    except (TypeError, ValueError):
        return None


def build_posture_sheet(wb, documents):
    """
    Crea (o recrea) la hoja de graficos despues de SBL General.
    Los porcentajes son formulas sobre la tabla de SBL General
    (Failed, No Data y Passed; Disabled no se considera). El score
    se toma de General.SecurityScore del JSON de cada cuenta.
    """

    if OVERVIEW_SHEET not in wb.sheetnames:
        print(f"No existe la hoja {OVERVIEW_SHEET}; no se crea {POSTURE_SHEET}")
        return

    overview = wb[OVERVIEW_SHEET]
    table = find_table(overview).displayName

    if POSTURE_SHEET in wb.sheetnames:
        del wb[POSTURE_SHEET]

    ws = wb.create_sheet(
        POSTURE_SHEET,
        index=wb.sheetnames.index(OVERVIEW_SHEET) + 1
    )

    ws.sheet_view.showGridLines = False

    widths = {"A": 14, "B": 22}
    for col, width in widths.items():
        ws.column_dimensions[col].width = width
    for col in range(3, 18):
        ws.column_dimensions[get_column_letter(col)].width = 10
    for col, width in {"R": 4, "S": 12, "T": 11, "U": 11, "V": 11}.items():
        ws.column_dimensions[col].width = width

    ws.merge_cells("A1:V1")
    ws["A1"] = "Postura de Seguridad"
    ws["A1"].font = Font(size=16)
    ws["A1"].alignment = Alignment(horizontal="center")

    block_height = 18
    start = 3

    for account in POSTURE_ACCOUNTS:

        result_col = f"{table}[Result {account}]"
        severity_col = f"{table}[Severity]"

        # Titulo del bloque
        ws.merge_cells(start_row=start, start_column=1, end_row=start, end_column=22)
        title = ws.cell(row=start, column=1, value=account)
        title.font = Font(bold=True, size=12)
        title.alignment = Alignment(horizontal="center")
        title.fill = TITLE_FILL
        title.border = Border(bottom=THIN)

        # Tabla de resultados
        top = start + 1
        total_expr = "+".join(
            f'COUNTIFS({result_col},"{r}")' for r in POSTURE_RESULTS
        )

        for col, text in enumerate(["Resultado", f"% Result {account}"], start=1):
            cell = ws.cell(row=top, column=col, value=text)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = HEADER_FILL

        for offset, result in enumerate(POSTURE_RESULTS, start=1):
            ws.cell(row=top + offset, column=1, value=result)
            cell = ws.cell(
                row=top + offset,
                column=2,
                value=f'=IFERROR(COUNTIFS({result_col},"{result}")/({total_expr}),0)'
            )
            cell.number_format = "0.00%"

        total_row = top + len(POSTURE_RESULTS) + 1
        ws.cell(row=total_row, column=1, value="Total general").font = Font(bold=True)
        total = ws.cell(
            row=total_row,
            column=2,
            value=f"=SUM(B{top + 1}:B{total_row - 1})"
        )
        total.number_format = "0.00%"
        total.font = Font(bold=True)
        for col in (1, 2):
            ws.cell(row=total_row, column=col).border = Border(top=THIN)

        # Score desde el JSON
        score_top = total_row + 2
        ws.merge_cells(start_row=score_top, start_column=1, end_row=score_top, end_column=2)
        header = ws.cell(row=score_top, column=1, value=f"SCORE {account}")
        header.font = Font(bold=True)
        header.fill = SCORE_FILL
        header.alignment = Alignment(horizontal="center")

        score = parse_score(
            documents.get(account, {}).get("General", {}).get("SecurityScore")
        )

        ws.merge_cells(
            start_row=score_top + 1, start_column=1,
            end_row=score_top + 7, end_column=2
        )
        score_cell = ws.cell(
            row=score_top + 1,
            column=1,
            value=score if score is not None else "N/A"
        )
        score_cell.number_format = "0%"
        score_cell.font = Font(size=22)
        score_cell.alignment = Alignment(horizontal="center", vertical="center")

        # Tabla por severidad (porcentaje sobre el total del bloque)
        sev_top = top
        sev_first_col = 19  # S

        ws.cell(row=sev_top, column=sev_first_col, value="Severity")
        for i, result in enumerate(POSTURE_RESULTS, start=1):
            ws.cell(row=sev_top, column=sev_first_col + i, value=result)
        for col in range(sev_first_col, sev_first_col + len(POSTURE_RESULTS) + 1):
            cell = ws.cell(row=sev_top, column=col)
            cell.font = Font(bold=True, color="FFFFFF")
            cell.fill = HEADER_FILL

        for r_off, severity in enumerate(POSTURE_SEVERITIES, start=1):
            ws.cell(row=sev_top + r_off, column=sev_first_col, value=severity)
            for c_off, result in enumerate(POSTURE_RESULTS, start=1):
                cell = ws.cell(
                    row=sev_top + r_off,
                    column=sev_first_col + c_off,
                    value=(
                        f'=IFERROR(COUNTIFS({result_col},"{result}",'
                        f'{severity_col},"{severity}")/({total_expr}),0)'
                    )
                )
                cell.number_format = "0.00%"

        # Grafico de torta
        pie = PieChart()
        pie.title = f"Postura Seguridad {account}"
        pie.add_data(
            Reference(ws, min_col=2, min_row=top, max_row=top + len(POSTURE_RESULTS)),
            titles_from_data=True
        )
        pie.set_categories(
            Reference(ws, min_col=1, min_row=top + 1, max_row=top + len(POSTURE_RESULTS))
        )
        series = pie.series[0]
        for idx, result in enumerate(POSTURE_RESULTS):
            point = DataPoint(idx=idx)
            point.graphicalProperties.solidFill = POSTURE_COLORS[result]
            point.graphicalProperties.line.solidFill = "FFFFFF"
            series.dPt.append(point)
        pie.title.overlay = False
        pie.legend.position = "r"
        pie.width = 12
        pie.height = 8
        ws.add_chart(pie, f"C{top}")

        # Grafico de barras horizontales por severidad
        bar = BarChart()
        bar.type = "bar"
        bar.grouping = "clustered"
        bar.title = "Controls Result by Severity"
        bar.add_data(
            Reference(
                ws,
                min_col=sev_first_col + 1,
                max_col=sev_first_col + len(POSTURE_RESULTS),
                min_row=sev_top,
                max_row=sev_top + len(POSTURE_SEVERITIES)
            ),
            titles_from_data=True
        )
        bar.set_categories(
            Reference(
                ws,
                min_col=sev_first_col,
                min_row=sev_top + 1,
                max_row=sev_top + len(POSTURE_SEVERITIES)
            )
        )
        for series, result in zip(bar.series, POSTURE_RESULTS):
            series.graphicalProperties.solidFill = POSTURE_COLORS[result]
            series.graphicalProperties.line.solidFill = POSTURE_COLORS[result]
        bar.y_axis.numFmt = "0%"
        bar.title.overlay = False
        bar.y_axis.majorGridlines = ChartLines()
        bar.y_axis.majorGridlines.spPr = GraphicalProperties(
            ln=LineProperties(solidFill="D9D9D9")
        )
        # Critical arriba, Medium abajo.
        bar.x_axis.scaling.orientation = "maxMin"
        bar.y_axis.crosses = "max"  # eje de porcentajes abajo
        bar.x_axis.delete = False
        bar.y_axis.delete = False
        bar.legend.position = "r"
        bar.width = 15
        bar.height = 8
        ws.add_chart(bar, f"J{top}")

        start += block_height


def write_table_sheet(wb, name, rows, columns):
    """
    Reemplaza los datos de una hoja conservando su posicion, encabezado
    y formato de columnas; si no existe, la crea al final.
    """

    if name in wb.sheetnames:

        ws = wb[name]

        data_styles = [
            copy(ws.cell(row=2, column=c)._style)
            for c in range(1, len(columns) + 1)
        ] if ws.max_row >= 2 else None

        if ws.max_row >= 2:
            ws.delete_rows(2, ws.max_row - 1)

        for idx, column in enumerate(columns, start=1):
            ws.cell(row=1, column=idx, value=column)

        new_sheet = False

    else:

        ws = wb.create_sheet(name)

        ws.append(columns)

        for cell in ws[1]:
            cell.font = Font(bold=True)

        data_styles = None
        new_sheet = True

    for offset, row in enumerate(rows, start=2):
        for idx, column in enumerate(columns, start=1):
            cell = ws.cell(row=offset, column=idx, value=row.get(column))
            if data_styles:
                cell._style = copy(data_styles[idx - 1])

    ws.auto_filter.ref = (
        f"A1:{get_column_letter(len(columns))}{max(len(rows) + 1, 1)}"
    )

    if new_sheet:

        ws.freeze_panes = "A2"

        for idx, column in enumerate(columns, start=1):

            width = max(
                [len(str(column))] +
                [len(str(r.get(column, ""))) for r in rows[:500]]
            )

            ws.column_dimensions[get_column_letter(idx)].width = min(width + 2, 70)


def report_filename(prefix):
    """Nombre con fecha y hora local de la ejecucion: <prefijo>ddmmyyyy_HHMM.xlsx"""

    return f"{prefix}{NOW:%d%m%Y_%H%M}.xlsx"


def save_to_report_dir(wb, filename):
    """
    Guarda el libro en la carpeta de reportes (OneDrive). Nunca modifica
    archivos existentes: si el nombre ya existe (misma fecha y minuto),
    agrega un sufijo ' (2)', ' (3)', ...
    """

    folder = get_secops_output_dir()
    output = folder / filename
    counter = 2

    while output.exists():
        output = folder / f"{Path(filename).stem} ({counter}).xlsx"
        counter += 1

    # Se genera primero en un temporal local y luego se mueve al destino.
    fd, temp_name = tempfile.mkstemp(suffix=".xlsx")
    os.close(fd)
    temp_file = Path(temp_name)

    try:
        wb.save(temp_file)

        try:
            shutil.move(str(temp_file), output)
        except PermissionError:
            raise SystemExit(
                f"No se pudo guardar {output}: sin permisos en la carpeta"
            )

    finally:
        if temp_file.exists():
            temp_file.unlink()

    return output


# ============================================================
# HALLAZGOS CRITICAL / HIGH
# ============================================================

CH_PREFIX = "SecurityHub - Critical-High - "
CH_SEVERITIES = ["CRITICAL", "HIGH"]
CH_SHEET_PREFIX = "Critical-High "
CH_COLUMNS = [
    "Cuenta", "Control", "Título", "Severidad", "Tipo de recurso",
    "ResourceId", "Región", "Entorno", "Grupo"
]
CH_INFO_SHEET = "Info Controles"
CH_SECOPS_INFO_SHEET = "Critical-High Info"
CH_INFO_COLUMNS = [
    "Control ID", "Título", "Severidad", "Descripción", "Enlace de remediación"
]
CH_EMPTY_TEXT = "Sin hallazgos Critical/High"


def query_critical_high(profile):
    """Hallazgos FAILED / NEW / ACTIVE de Security Hub con severidad Critical o High."""

    print(f"Profile={profile} Critical/High")

    session = boto3.Session(
        profile_name=profile,
        region_name=REGION
    )

    client = session.client("securityhub")

    filters = {
        "SeverityLabel": [
            {"Value": s, "Comparison": "EQUALS"} for s in CH_SEVERITIES
        ],
        "ComplianceStatus": [{"Value": "FAILED", "Comparison": "EQUALS"}],
        "WorkflowStatus": [{"Value": "NEW", "Comparison": "EQUALS"}],
        "RecordState": [{"Value": "ACTIVE", "Comparison": "EQUALS"}],
        "ProductName": [{"Value": "Security Hub", "Comparison": "EQUALS"}]
    }

    findings = []

    for page in client.get_paginator("get_findings").paginate(
        Filters=filters,
        PaginationConfig={"PageSize": 100}
    ):
        findings.extend(page.get("Findings", []))

    return findings


def critical_high_rows(findings, titles=None):
    """Una fila por hallazgo (primer recurso), ordenadas por severidad, control y recurso."""

    rows = []

    for finding in findings:

        resources = finding.get("Resources") or [{}]
        resource = resources[0]
        entorno, grupo = get_tags(resource)

        control = (
            finding.get("Compliance", {}).get("SecurityControlId")
            or finding.get("ProductFields", {}).get("ControlId")
            or "None"
        )

        rows.append({
            "Cuenta": finding.get("AwsAccountId", "None"),
            "Control": control,
            "Título": (titles or {}).get(control) or finding.get("Title"),
            "Severidad": str(finding.get("Severity", {}).get("Label", "")).title(),
            "Tipo de recurso": resource.get("Type", "None"),
            "ResourceId": resource.get("Id", "None"),
            "Región": resource.get("Region") or finding.get("Region", "None"),
            "Entorno": entorno,
            "Grupo": grupo
        })

    # Sin hallazgos consolidados, Security Hub genera un hallazgo por
    # estandar habilitado para el mismo control y recurso: se deja una
    # fila por (cuenta, control, recurso).
    unique = {}

    for row in rows:
        unique.setdefault(
            (row["Cuenta"], row["Control"], row["ResourceId"]), row
        )

    rows = list(unique.values())

    order = {s.title(): i for i, s in enumerate(CH_SEVERITIES)}

    rows.sort(key=lambda r: (
        order.get(r["Severidad"], len(order)),
        str(r["Control"]),
        str(r["ResourceId"])
    ))

    return rows


def collect_critical_high(catalog=None):
    """{cuenta: filas} para cada perfil de ACCOUNT_PROFILES."""

    data = {}

    for profile in ACCOUNT_PROFILES:

        account = profile.upper()

        try:
            data[account] = critical_high_rows(
                query_critical_high(profile),
                {k: v.get("title") for k, v in (catalog or {}).items()}
            )
        except Exception as e:
            raise SystemExit(
                f"ERROR consultando Critical/High en {profile}: {e}"
            )

        print(f"{account}: {len(data[account])} hallazgos Critical/High")

    return data


def write_critical_high_sheet(wb, name, rows):
    """Crea (o recrea al final) una hoja con los hallazgos Critical/High."""

    if name in wb.sheetnames:
        del wb[name]

    ws = wb.create_sheet(name)

    ws.append(CH_COLUMNS)

    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = HEADER_FILL

    if rows:
        for row in rows:
            ws.append([row.get(c) for c in CH_COLUMNS])
    else:
        ws.append([CH_EMPTY_TEXT])

    critical_font = Font(color="C00000", bold=True)
    sev_col = CH_COLUMNS.index("Severidad") + 1

    for r in range(2, ws.max_row + 1):

        if ws.cell(row=r, column=sev_col).value == "Critical":
            ws.cell(row=r, column=sev_col).font = critical_font


    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(CH_COLUMNS))}{ws.max_row}"

    widths = {
        "Cuenta": 14, "Control": 14, "Título": 60, "Severidad": 10,
        "Tipo de recurso": 26, "ResourceId": 70, "Región": 11,
        "Entorno": 10, "Grupo": 18
    }

    for idx, column in enumerate(CH_COLUMNS, start=1):
        ws.column_dimensions[get_column_letter(idx)].width = widths.get(column, 14)

    return ws


def get_control_definitions(control_ids):
    """Title y Description (en ingles) de la API de Security Hub."""

    session = boto3.Session(
        profile_name=ACCOUNT_PROFILES[0],
        region_name=REGION
    )

    client = session.client("securityhub")

    definitions = {}

    for control_id in sorted(control_ids):

        try:
            data = client.get_security_control_definition(
                SecurityControlId=control_id
            )["SecurityControlDefinition"]

            definitions[control_id] = {
                "Título": data.get("Title"),
                "Severidad": str(data.get("SeverityRating", "")).title() or None,
                "Descripción": data.get("Description"),
                "Enlace de remediación": data.get("RemediationUrl")
            }

        except Exception as e:
            print(f"Sin definicion para {control_id}: {e}")

    return definitions


_DEFINITIONS_CACHE = {}


def ch_definitions(ch_data):
    """Definiciones de los controles fallidos, consultadas una sola vez."""

    missing = [c for c in failed_control_ids(ch_data) if c not in _DEFINITIONS_CACHE]

    if missing:
        _DEFINITIONS_CACHE.update(get_control_definitions(missing))

    return _DEFINITIONS_CACHE


def failed_control_ids(ch_data):
    """Controles con hallazgos Critical/High en alguna cuenta, en orden de severidad."""

    order = {s.title(): i for i, s in enumerate(CH_SEVERITIES)}
    seen = {}

    for rows in ch_data.values():
        for row in rows:
            rank = order.get(row["Severidad"], len(order))
            seen[row["Control"]] = min(rank, seen.get(row["Control"], rank))

    return sorted(seen, key=lambda c: (seen[c], c))


def write_control_info_sheet(wb, name, ch_data, definitions, index=None):
    """Hoja con Control ID, Titulo y Descripcion de cada control fallido."""

    if name in wb.sheetnames:
        del wb[name]

    ws = wb.create_sheet(name, index=index)

    ws.append(CH_INFO_COLUMNS)

    for cell in ws[1]:
        cell.font = Font(bold=True, color="FFFFFF")
        cell.fill = HEADER_FILL

    fallback = {
        row["Control"]: {"Título": row["Título"], "Severidad": row["Severidad"]}
        for rows in ch_data.values()
        for row in rows
    }

    controls = failed_control_ids(ch_data)

    if not controls:
        ws.append([CH_EMPTY_TEXT])

    for control_id in controls:

        info = definitions.get(control_id, {})

        ws.append([
            control_id,
            info.get("Título") or fallback.get(control_id, {}).get("Título"),
            info.get("Severidad") or fallback.get(control_id, {}).get("Severidad"),
            info.get("Descripción"),
            info.get("Enlace de remediación")
        ])

        url = info.get("Enlace de remediación")

        if url:
            link = ws.cell(row=ws.max_row, column=len(CH_INFO_COLUMNS))
            link.hyperlink = url
            link.style = "Hyperlink"

    for row in ws.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(wrap_text=True, vertical="top")

    ws.freeze_panes = "A2"
    ws.auto_filter.ref = f"A1:{get_column_letter(len(CH_INFO_COLUMNS))}{ws.max_row}"

    sev_col = CH_INFO_COLUMNS.index("Severidad") + 1

    for r in range(2, ws.max_row + 1):
        if ws.cell(row=r, column=sev_col).value == "Critical":
            ws.cell(row=r, column=sev_col).font = Font(color="C00000", bold=True)

    for col, width in {"A": 16, "B": 55, "C": 11, "D": 90, "E": 45}.items():
        ws.column_dimensions[col].width = width

    return ws


def generate_critical_high_excel(ch_data):
    """Libro nuevo con una hoja por cuenta."""

    wb = Workbook()
    wb.remove(wb.active)

    for account, rows in ch_data.items():
        write_critical_high_sheet(wb, account, rows)

    write_control_info_sheet(
        wb, CH_INFO_SHEET, ch_data, ch_definitions(ch_data)
    )

    return save_to_report_dir(
        wb,
        report_filename(CH_PREFIX)
    )


def generate_secops_excel(documents, rows, summary, ch_data=None):

    base_file = latest_secops_base_file()

    print(f"Excel base: {base_file.name}")

    wb = load_workbook(base_file)

    sync_control_ids(wb, documents)

    for account, document in documents.items():

        if account not in wb.sheetnames:
            print(f"Hoja {account} no existe en el Excel base, se omite")
            continue

        updated = update_account_sheet(
            wb[account],
            document.get("Controls", {})
        )

        print(f"Hoja {account}: {updated} controles actualizados desde JSON")

    build_posture_sheet(wb, documents)

    write_table_sheet(
        wb,
        FINDINGS_SHEET,
        rows,
        ["Control", "Título", "AccountId", "ResourceId", "Entorno", "Grupo"]
    )

    write_table_sheet(
        wb,
        SUMMARY_SHEET,
        summary,
        ["Control", "Título", "Total hallazgos", "Estado"]
    )

    # Total checks y SBL General son formulas: Excel las recalcula al abrir.
    wb.calculation.fullCalcOnLoad = True

    if ch_data:
        write_control_info_sheet(
            wb, CH_SECOPS_INFO_SHEET, ch_data, ch_definitions(ch_data)
        )

        for account, ch_rows in ch_data.items():
            write_critical_high_sheet(
                wb, f"{CH_SHEET_PREFIX}{account}", ch_rows
            )

    return save_to_report_dir(
        wb,
        report_filename(SECOPS_PREFIX)
    )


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

    latest_files = get_latest_json_files()

    if not latest_files:
        raise SystemExit(
            "No se encontraron JSON en el bucket "
            f"(ultimos {LOOKBACK_DAYS} dias)"
        )

    documents = load_documents(latest_files)

    control_catalog = (
        build_control_catalog(documents)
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

    secops_output = None
    ch_output = None
    ch_data = None

    if args.excel or args.critical_high:
        ch_data = collect_critical_high(control_catalog)

    if args.critical_high:
        ch_output = generate_critical_high_excel(ch_data)

    if args.excel:
        secops_output = generate_secops_excel(
            documents, rows, summary, ch_data
        )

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

    if secops_output:
        print(
            f"Excel SecOps: "
            f"{secops_output}"
        )

    if ch_output:
        print(
            f"Excel Critical/High: "
            f"{ch_output}"
        )

    print("=" * 60)


if __name__ == "__main__":
    main()