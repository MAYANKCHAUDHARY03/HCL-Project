from pathlib import Path
import re
import textwrap


def _pdf_escape(text: str) -> str:
    clean = text.encode("latin-1", errors="replace").decode("latin-1")
    return clean.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def _format_table_row(line: str) -> str:
    cells = [c.strip() for c in line.strip().strip("|").split("|")]
    widths = [19, 8, 14, 17, 14, 16, 5, 19]
    formatted = []
    for i, cell in enumerate(cells):
        if i == 0 and cell.endswith(" UTC"):
            cell = cell[:-4]
        w = widths[i] if i < len(widths) else 14
        val = cell[: w - 1] + "." if len(cell) > w else cell
        formatted.append(val.ljust(w))
    return " ".join(formatted).rstrip()


def _strip_md_links(text: str) -> str:
    return re.sub(r"\[([^\]]+)\]\((https?://[^)]+)\)", r"\1 (\2)", text)


def markdown_to_pdf(md_text: str, pdf_path: str | Path) -> Path:
    """Render a markdown report into a multi-page A4 PDF with clickable URI links."""
    page_w, page_h = 595, 842
    margin_x = 42
    top_y = 795
    bottom_y = 52

    pages: list[list[str]] = [[]]
    page_annots: list[list[tuple[float, float, float, float, str]]] = [[]]
    y = top_y

    def new_page() -> None:
        nonlocal y
        pages.append([])
        page_annots.append([])
        y = top_y

    def add_line(text: str, font: str = "F1", size: int = 10, x: int = margin_x, lead: int = 14) -> None:
        nonlocal y
        if y < bottom_y:
            new_page()

        text = _strip_md_links(text)
        url_match = re.search(r"(https?://\S+)", text)
        if url_match and font in ("F1", "F2"):
            url = url_match.group(1).rstrip(".,)")
            prefix = text[: url_match.start()]
            suffix = text[url_match.start() + len(url) :]
            char_w = size * 0.50
            url_x = x + len(prefix) * char_w
            url_w = max(len(url) * char_w, 40)

            pages[-1].append(f"BT /{font} {size} Tf {x} {y} Td 0 0 0 rg ({_pdf_escape(prefix)}) Tj ET")
            pages[-1].append(f"BT /{font} {size} Tf {url_x:.1f} {y} Td 0 0.25 0.65 rg ({_pdf_escape(url)}) Tj 0 0 0 rg ET")
            if suffix:
                suf_x = url_x + len(url) * char_w
                pages[-1].append(f"BT /{font} {size} Tf {suf_x:.1f} {y} Td 0 0 0 rg ({_pdf_escape(suffix)}) Tj ET")
            page_annots[-1].append((url_x, y - 2, url_x + url_w, y + size + 2, url))
        else:
            escaped = _pdf_escape(text)
            pages[-1].append(f"BT /{font} {size} Tf {x} {y} Td ({escaped}) Tj ET")
        y -= lead

    def add_rule() -> None:
        nonlocal y
        if y < bottom_y + 6:
            new_page()
        pages[-1].append(f"0.6 w {margin_x} {y} m {page_w - margin_x} {y} l S")
        y -= 10

    for line in md_text.splitlines():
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
            if set(stripped.replace("|", "").replace("-", "").replace(":", "").strip()) == set():
                continue
            row_txt = _format_table_row(stripped)
            add_line(row_txt, font="F3", size=6.5, x=margin_x, lead=10)
        elif stripped.startswith("- "):
            indent = 2 if line.startswith("  - ") else 0
            bullet_x = margin_x + 8 + indent * 6
            clean_bullet = _strip_md_links(stripped[2:])
            if "http://" in clean_bullet or "https://" in clean_bullet:
                add_line("- " + clean_bullet, font="F1", size=9, x=bullet_x, lead=12)
            else:
                wrapped = textwrap.wrap(clean_bullet, width=84 - indent * 4) or [""]
                for idx, wline in enumerate(wrapped):
                    prefix = "- " if idx == 0 else "  "
                    add_line(prefix + wline, font="F1", size=9, x=bullet_x, lead=12)
        else:
            clean_line = _strip_md_links(stripped)
            if "http://" in clean_line or "https://" in clean_line:
                add_line(clean_line, font="F1", size=9, lead=12)
            else:
                wrapped = textwrap.wrap(clean_line, width=90) or [""]
                for wline in wrapped:
                    add_line(wline, font="F1", size=9, lead=12)

    total_pages = len(pages)
    for idx, cmds in enumerate(pages, start=1):
        cmds.append(f"BT /F1 8 Tf {page_w - 85} 28 Td (Page {idx} of {total_pages}) Tj ET")

    objects: list[bytes] = []
    objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
    objects.append(b"")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold >>")
    objects.append(b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier >>")

    page_obj_ids: list[int] = []
    for page_idx, cmds in enumerate(pages):
        annot_ids: list[int] = []
        for x1, y1, x2, y2, uri in page_annots[page_idx]:
            annot_id = len(objects) + 1
            annot_ids.append(annot_id)
            safe_uri = _pdf_escape(uri)
            objects.append(
                (
                    f"<< /Type /Annot /Subtype /Link /Rect [{x1:.1f} {y1:.1f} {x2:.1f} {y2:.1f}] "
                    f"/Border [0 0 0] /A << /S /URI /URI ({safe_uri}) >> >>"
                ).encode("ascii")
            )

        stream_data = "\n".join(cmds).encode("latin-1", errors="replace")
        content_obj_id = len(objects) + 1
        objects.append(
            f"<< /Length {len(stream_data)} >>\nstream\n".encode("ascii")
            + stream_data
            + b"\nendstream"
        )
        page_obj_id = len(objects) + 1
        page_obj_ids.append(page_obj_id)
        annots_entry = (
            f"/Annots [ {' '.join(f'{aid} 0 R' for aid in annot_ids)} ] " if annot_ids else ""
        )
        objects.append(
            (
                f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {page_w} {page_h}] "
                f"/Resources << /Font << /F1 3 0 R /F2 4 0 R /F3 5 0 R >> >> "
                f"{annots_entry}/Contents {content_obj_id} 0 R >>"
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
