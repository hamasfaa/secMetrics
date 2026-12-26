"""
Aplikasi contoh - API sederhana untuk dijadikan target scan.

Tujuan aplikasi ini BUKAN menjadi aplikasi yang bagus, melainkan menjadi
target yang realistis: sebuah service FastAPI kecil yang punya Dockerfile,
punya dependency, dan karenanya punya permukaan serangan yang bisa dipindai.
Kerentanan sengaja ditanam lewat requirements.txt dan base image, bukan lewat
kode di bawah ini.
"""

from fastapi import FastAPI, HTTPException
from pydantic import BaseModel

app = FastAPI(
    title="secMetrics Demo API",
    description="Aplikasi contoh yang sengaja memakai dependency rentan.",
    version="0.1.0",
)

# "Database" in-memory. Cukup untuk membuat aplikasi terasa nyata.
_ITEMS: dict[int, "Item"] = {}


class Item(BaseModel):
    id: int
    name: str
    owner: str


@app.get("/health")
def health():
    """Endpoint kesehatan - dipakai healthcheck Docker."""
    return {"status": "ok"}


@app.get("/items")
def list_items():
    return {"items": list(_ITEMS.values()), "count": len(_ITEMS)}


@app.post("/items", status_code=201)
def create_item(item: Item):
    if item.id in _ITEMS:
        raise HTTPException(status_code=409, detail="item sudah ada")
    _ITEMS[item.id] = item
    return item


@app.get("/items/{item_id}")
def get_item(item_id: int):
    if item_id not in _ITEMS:
        raise HTTPException(status_code=404, detail="item tidak ditemukan")
    return _ITEMS[item_id]
