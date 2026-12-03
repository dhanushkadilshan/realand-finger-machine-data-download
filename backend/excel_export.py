"""Build the attendance workbook returned by the download button."""

from __future__ import annotations

import io
from datetime import datetime

from openpyxl import Workbook
from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
from openpyxl.utils import get_column_letter

HEADERS = ("Machine", "IP", "User ID", "Name", "Verify mode", "In/Out", "Date", "Time")
WIDTHS = (22, 16, 12, 24, 32, 16, 14, 12)


def build_workbook(machine_name: str, ip: str, punches: list[dict]) -> bytes:
    book = Workbook()
    sheet = book.active
    sheet.title = "Attendance"

    header_font = Font(bold=True, color="FFFFFF", name="Calibri", size=11)
    header_fill = PatternFill("solid", fgColor="1F4D3A")
    thin = Border(
        left=Side(style="thin", color="D9E2DC"),
        right=Side(style="thin", color="D9E2DC"),
        top=Side(style="thin", color="D9E2DC"),
        bottom=Side(style="thin", color="D9E2DC"),
    )
    body_font = Font(name="Calibri", size=11)

    for column, title in enumerate(HEADERS, start=1):
        cell = sheet.cell(1, column, title)
        cell.font = header_font
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="left", vertical="center")
        cell.border = thin

    for row_index, punch in enumerate(punches, start=2):
        when: datetime = punch["timestamp"]
        values = (
            machine_name,
            ip,
            punch["user_id"],
            punch.get("name") or "",
            punch.get("verify_mode") or "",
            punch.get("in_out") or "",
            when.date(),
            when.time().replace(microsecond=0),
        )
        for column, value in enumerate(values, start=1):
            cell = sheet.cell(row_index, column, value)
            cell.font = body_font
            cell.border = thin
            cell.alignment = Alignment(vertical="center")
        sheet.cell(row_index, 7).number_format = "YYYY-MM-DD"
        sheet.cell(row_index, 8).number_format = "HH:MM:SS"

    for index, width in enumerate(WIDTHS, start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width

    sheet.auto_filter.ref = f"A1:H{max(1, len(punches) + 1)}"
    sheet.freeze_panes = "A2"
    sheet.row_dimensions[1].height = 22
    sheet.page_setup.orientation = "landscape"
    sheet.page_setup.fitToPage = True
    sheet.page_setup.fitToWidth = 1
    sheet.page_setup.fitToHeight = 0
    sheet.sheet_properties.pageSetUpPr.fitToPage = True

    buffer = io.BytesIO()
    book.save(buffer)
    return buffer.getvalue()
