from pathlib import Path
import textwrap


def _pdf_escape(text: str) -> str:
    clean = text.encode("latin-1", errors="replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _format_table_row(line: str) -> str:
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    # Compact columns so the 8-column alert table fits cleanly on A4 portrait
    widths = [19, 8, 14, 17, 14, 16, 5, 19]
    formatted = []
    for i, cell in enumerate(cells):
        if i == 0 and cell.endswith(" UTC"):
            cell = cell[:-4]
        w = widths[i] if i < len(widths) else 14
        val = cell[: w - 1] + "." if len(cell) > w else cell
        formatted.append(val.ljust(w))
    return " ".join(formatted).rstrip()


def markdown_to_pdf(md_text: str, pdf_path: str | Path) -> Path:
    """Render a plain markdown report into a multi-page A4 PDF using built-in Type1 fonts."""
    page_w, page_h = 595, 842
    margin_x = 42
    top_y = 795
    bottom_y = 52

    pages: list[list[str]] = [[]]
    y = top_y

    def new_page() -> None:
        nonlocal y
        pages.append([])
        y = top_y

    def add_line(text: str, font: str = "F1", size: int = 10, x: int = margin_x, lead: int = 14) -> None:
        nonlocal y
        if y < bottom_y:
            new_page()
        escaped = _pdf_escape(text)
        pages[-1].append(f"BT /{font} {size} Tf {x} {y} Td ({escaped}) Tj ET")
        y -= lead

    def add_rule() -> None:
        nonlocal y
        if y < bottom_y + 6:
            new_page()
        pages[-1].append(f"0.6 w {margin_x} {y} m {page_w - margin_x} {y} l S")
        y -= 10

    raw_lines = md_text.splitlines()
    for line in raw_lines:
        stripped = line.strip()
        if not stripped:
            y -= 6
            continue

        if stripped.startswith("# "):
            if y < top_y - 10:
                y -= 6
            add_line(stripped[2:], font="F2", size=15, lead=18)
            add_rule()
        elif stripped.startswith("## "):
            y -= 6
            add_line(stripped[3:], font="F2", size=12, lead=16)
        elif stripped.startswith("### "):
            y -= 4
            add_line(stripped[4:], font="F2", size=10, lead=14)
        elif stripped.startswith("|"):
            # Skip markdown separator row |---|---|
            if set(stripped.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
                continue
            row_txt = _format_table_row(stripped)
            add_line(row_txt, font="F3", size=6.5, x=margin_x, lead=10)
        elif stripped.startswith("- "):
            indent = 2 if line.startswith("  - ") else 0
            bullet_x = margin_x + 8 + indent * 6
            wrapped = textwrap.wrap(stripped[2:], width=84 - indent * 4) or [""]
            for idx, wline in enumerate(wrapped):
                prefix = "- " if idx == 0 else "  "
                add_line(prefix + wline, font="F1", size=9, x=bullet_x, lead=12)
        else:
            wrapped = textwrap.wrap(stripped, width=90) or [""]
            for wline in wrapped:
                add_line(wline, font="F1", size=9, lead=12)

    # Add page numbers
    total_pages = len(pages)
    for idx, cmds in enumerate(pages, start=1):
        cmds.append(f"BT /F1 8 Tf {page_w - 85} 28 Td (Page {idx} of {total_pages}) Tj ET")

    # Assemble PDF objects
    objects: list[bytes] = []
    # 1: Catalog, 2: Pages (placeholder), 3..5: Fonts
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")  # filled after page obj IDs are known
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    page_obj_ids: list[int] = []
    for cmds in pages:
        stream_data = "\n".join(cmds).encode("latin-1", errors="replace")
        content_obj_id = len(objects) + 1
        objects.append(
            f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
            + stream_data
            + b"\nendstream"
        )
        page_obj_id = len(objects) + 1
        page_obj_ids.append(page_obj_id)
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"/Contents {content_obj_id} 0 R >>"
            ).encode("ascii")
        )

    kids_str = " ".join(f"{pid} 0 R" for pid in page_obj_ids)
    objects[1] = f"<< /Type /Pages /Kids [ {kids_str} ] /Count {len(page_obj_ids)} >>".encode("ascii")

    out_path = Path(pdf_path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(b"%PDF-1.4\n")
        offsets: list[int] = [0]
        for obj_id, body in enumerate(objects, start=1):
            offsets.append(f.tell())
            f.write(f"{obj_id} 0 obj\n".encode("ascii"))
            f.write(body)
            f.write(b"\nendobj\n")

        xref_pos = f.tell()
        f.write(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        f.write(b"0000000000 65535 f \n")
        for off in offsets[1:]:
            f.write(f"{off:010d} 00000 n \n".encode("ascii"))
        f.write(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
    return out_path
