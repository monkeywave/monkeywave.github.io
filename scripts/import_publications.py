"""Refresh Daniel Baier's published papers. Run with python3 scripts/import_publications.py."""

import argparse
import json
import re
import subprocess
from html import unescape
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import quote

ORCID = "0000-0001-8920-0014"
CATALOG = Path(__file__).resolve().parents[1] / "data" / "publications.json"
PAPER_TYPES = {"journal-article", "conference-paper", "book-chapter"}


def fetch(url, accept="application/json"):
    response = subprocess.run(
        ["curl", "--fail", "--silent", "--show-error", "--location", "--max-time", "30",
         "--retry", "3", "--header", f"Accept: {accept}", url],
        check=True, stdout=subprocess.PIPE,
    )
    return json.loads(response.stdout)


def normalize_doi(value):
    return re.sub(r"^(?:https?://(?:dx\.)?doi\.org/|doi:\s*)", "", value.strip().lower())


def paper_dois():
    works = fetch(f"https://pub.orcid.org/v3.0/{ORCID}/works")
    dois = set()
    for group in works["group"]:
        for work in group["work-summary"]:
            if work["type"] not in PAPER_TYPES:
                continue
            for identifier in work["external-ids"]["external-id"]:
                if identifier["external-id-type"] != "doi" or identifier["external-id-relationship"] != "self":
                    continue
                dois.add(normalize_doi(identifier["external-id-value"]))
    return dois


def publisher_metadata(doi):
    work = fetch(f"https://doi.org/{quote(doi, safe='/')}", "application/vnd.citationstyles.csl+json")
    authors = [
        author.get("literal") or author.get("name") or " ".join(filter(None, (author.get("given"), author["family"])))
        for author in work["author"]
    ]
    parts = work["issued"]["date-parts"][0]
    return {
        "doi": doi,
        "title": unescape(re.sub(r"<[^>]+>", "", work["title"])).strip(),
        "authors": authors,
        "venue": work["container-title"],
        "published": "-".join(f"{part:02d}" for part in parts),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("doi", nargs="*", help="additional DOI of a paper by Daniel Baier")
    extra = {normalize_doi(value) for value in parser.parse_args().doi}
    papers = json.loads(CATALOG.read_text(encoding="utf-8"))
    by_doi = {paper["doi"].lower(): paper for paper in papers if paper.get("doi")}
    for doi in sorted(paper_dois() | extra):
        metadata = publisher_metadata(doi)
        paper = by_doi.get(doi)
        if paper is None:
            # Keep the manuscript and local links when a forthcoming paper gets its DOI.
            paper = next((p for p in papers if not p.get("doi")
                          and p["title"].casefold() == metadata["title"].casefold()), None)
        if paper is None:
            paper = {}
            papers.append(paper)
        paper.update(metadata)

    # Replace the catalog only after all publisher records have been read.
    result = json.dumps(papers, ensure_ascii=False, indent=2) + "\n"
    if result != CATALOG.read_text(encoding="utf-8"):
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=CATALOG.parent, delete=False) as output:
            output.write(result)
        Path(output.name).replace(CATALOG)
    print(f"{len(papers)} publication records in {CATALOG}")


if __name__ == "__main__":
    main()
