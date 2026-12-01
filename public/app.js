// Página del escáner. Todo el texto que viene del servidor se inserta con textContent (nunca innerHTML).
const $ = (id) => document.getElementById(id);
const NIVELES = ["Crítica", "Alta", "Media", "Baja", "Info"];
const CLASE = { "Crítica": "s-critica", "Alta": "s-alta", "Media": "s-media", "Baja": "s-baja", "Info": "s-info" };

async function api(ruta, opciones = {}) {
  const r = await fetch(ruta, { headers: { "Content-Type": "application/json" }, ...opciones });
  let datos = null;
  try { datos = await r.json(); } catch { /* respuesta sin cuerpo */ }
  if (!r.ok) {
    const error = new Error((datos && datos.detail) || `Error ${r.status}`);
    error.estado = r.status;
    throw error;
  }
  return datos;
}

function mostrar(vista) {
  $("vista-entrar").hidden = vista !== "entrar";
  $("vista-app").hidden = vista !== "app";
}

function el(etiqueta, clase, texto) {
  const e = document.createElement(etiqueta);
  if (clase) e.className = clase;
  if (texto !== undefined) e.textContent = texto;
  return e;
}

function chips(conteo) {
  const caja = el("div", "chips");
  let total = 0;
  for (const n of NIVELES) {
    const c = conteo[n] || 0;
    total += c;
    if (c) caja.append(el("span", `chip ${CLASE[n]}`, `${c} ${n}`));
  }
  if (!total) caja.append(el("span", "chip cero", "Sin hallazgos"));
  return caja;
}

function abrirReporte(id) {
  window.open(`/api/escaneos/${id}/reporte`, "_blank", "noopener");
}

async function cargarHistorial() {
  const filas = await api("/api/escaneos");
  const cuerpo = $("filas");
  cuerpo.replaceChildren();
  $("vacio").hidden = filas.length > 0;
  $("tabla").hidden = filas.length === 0;
  $("total").textContent = filas.length ? `${filas.length} análisis` : "";
  for (const f of filas) {
    const tr = document.createElement("tr");
    tr.append(el("td", "", new Date(f.creado).toLocaleString("es-DO", { dateStyle: "medium", timeStyle: "short" })));
    tr.append(el("td", "sitio", f.url));
    const tdChips = el("td");
    tdChips.append(chips(f.conteo));
    tr.append(tdChips);
    tr.append(el("td", "", `${Math.round(f.duracion)} s`));
    const acciones = el("td", "acciones");
    const ver = el("button", "enlace", "Ver reporte");
    ver.type = "button";
    ver.addEventListener("click", () => abrirReporte(f.id));
    const borrar = el("button", "enlace peligro", "Borrar");
    borrar.type = "button";
    borrar.addEventListener("click", async () => {
      if (!confirm(`¿Borrar el análisis de ${f.url}?`)) return;
      await api(`/api/escaneos/${f.id}`, { method: "DELETE" });
      cargarHistorial();
    });
    acciones.append(ver, borrar);
    tr.append(acciones);
    cuerpo.append(tr);
  }
}

async function iniciar() {
  try {
    const s = await api("/api/sesion");
    $("max-paginas").textContent = s.max_paginas;
    mostrar("app");
    try {
      await cargarHistorial();
    } catch (e) {
      $("vacio").hidden = false;
      $("vacio").textContent = e.message;  // por ejemplo, si falta conectar la base de datos
    }
  } catch (e) {
    if (e.estado === 401) mostrar("entrar");
    else { mostrar("entrar"); $("error-entrar").textContent = e.message; }
  }
}

$("form-entrar").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const boton = ev.submitter;
  boton.disabled = true;
  $("error-entrar").textContent = "";
  try {
    await api("/api/entrar", { method: "POST", body: JSON.stringify({ clave: $("clave").value }) });
    $("clave").value = "";
    await iniciar();
  } catch (e) {
    $("error-entrar").textContent = e.message;
  } finally {
    boton.disabled = false;
  }
});

$("salir").addEventListener("click", async () => {
  await api("/api/salir", { method: "POST" });
  mostrar("entrar");
});

$("url").addEventListener("input", () => { $("error-analizar").textContent = ""; });
$("permiso").addEventListener("change", () => { $("error-analizar").textContent = ""; });

$("form-analizar").addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const url = $("url").value.trim();
  if (!url) { $("error-analizar").textContent = "Escribe la dirección del sitio."; return; }
  if (!$("permiso").checked) {
    $("error-analizar").textContent = "Marca que el sitio es tuyo o que tienes permiso para analizarlo.";
    return;
  }
  $("boton-analizar").disabled = true;
  $("progreso").hidden = false;
  $("ultimo").hidden = true;
  $("error-analizar").textContent = "";
  try {
    const r = await api("/api/escaneos", {
      method: "POST",
      body: JSON.stringify({ url, permiso: true, firebase: $("firebase").checked }),
    });
    const ultimo = $("ultimo");
    ultimo.replaceChildren(
      el("span", "", `Listo: ${r.paginas} página(s) revisada(s).`),
      chips(r.conteo),
    );
    const ver = el("button", "", "Ver reporte");
    ver.type = "button";
    ver.addEventListener("click", () => abrirReporte(r.id));
    ultimo.append(ver);
    ultimo.hidden = false;
    await cargarHistorial();
  } catch (e) {
    if (e.estado === 401) { mostrar("entrar"); return; }
    $("error-analizar").textContent = e.message;
  } finally {
    $("boton-analizar").disabled = false;
    $("progreso").hidden = true;
  }
});

iniciar();
