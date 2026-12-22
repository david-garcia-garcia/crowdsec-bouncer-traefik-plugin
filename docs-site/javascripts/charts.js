// Replaces each chart image (<img data-chart>, set by site.py) with an interactive Chart.js chart drawn
// from the JSON next to the image. Without JavaScript, or if anything fails, the image stays.
(function () {
  "use strict";

  const LIBRARY = new URL("chart-4.6.3.umd.min.js", document.currentScript.src).href;
  // Same slots as docs-site/charts.py, with a step of each for the dark background.
  const COLORS = {
    blue: ["#257de0", "#338ced"],
    orange: ["#f47230", "#e76624"],
    green: ["#00b894", "#00a888"],
    violet: ["#6a4ce2", "#9887ef"],
    pink: ["#ee7fac", "#e24d8b"],
    gray: ["#7a7f8c", "#9aa1b0"],
  };
  let library;
  let shown = [];

  function loadLibrary() {
    library ??= new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = LIBRARY;
      script.onload = () => resolve(window.Chart);
      script.onerror = reject;
      document.head.append(script);
    });
    return library;
  }

  function theme() {
    const dark = document.body.dataset.mdColorScheme === "slate";
    return {
      color: (name) => COLORS[name][dark ? 1 : 0],
      text: dark ? "#b5bac4" : "#5f6368",
      grid: dark ? "rgba(255,255,255,.1)" : "rgba(0,0,0,.09)",
      surface: getComputedStyle(document.body).getPropertyValue("--md-default-bg-color").trim() || "#fff",
    };
  }

  function format(value, unit) {
    if (unit === "ms") return value >= 1000 ? value / 1000 + " s" : +value.toPrecision(3) + " ms";
    return value.toLocaleString("en-US", { maximumFractionDigits: 2 });
  }

  function options(panel, data, look) {
    const font = { family: getComputedStyle(document.body).fontFamily, size: 11 };
    return {
      animation: false,
      maintainAspectRatio: false,
      interaction: { mode: "index", intersect: false },
      scales: {
        x: {
          type: "linear",
          min: 0,
          max: data.x.max,
          title: { display: true, text: data.x.title, color: look.text, font },
          ticks: { color: look.text, font, stepSize: data.x.max / 4, callback: (value) => format(value) },
          grid: { display: false },
          border: { color: look.text },
        },
        y: {
          type: panel.log ? "logarithmic" : "linear",
          min: panel.log ? panel.min : 0,
          max: panel.max,
          ticks: {
            color: look.text,
            font,
            stepSize: panel.log ? undefined : panel.max / 4,
            callback: (value) => (panel.log && !Number.isInteger(+Math.log10(value).toFixed(6)) ? null : format(value, panel.unit)),
          },
          grid: { color: (tick) => (tick.tick.label ? look.grid : "transparent") },
          border: { display: false },
        },
      },
      plugins: {
        legend: { display: false },
        tooltip: {
          filter: (item) => !item.dataset.isLimit,
          itemSort: (a, b) => b.parsed.y - a.parsed.y,
          boxPadding: 4,
          callbacks: {
            title: (items) => (items.length ? items[0].parsed.x.toLocaleString("en-US") + " " + data.x.title : ""),
            label: (item) => " " + item.dataset.label + ": " + format(item.parsed.y, panel.unit) + (panel.unit === "ms" ? "" : " " + panel.unit),
          },
        },
      },
    };
  }

  function datasets(panel, data, off, look) {
    const sets = data.series.map((series, n) => ({
      label: series.name,
      data: (panel.values[n] || []).map((y, i) => ({ x: data.x.values[i], y })),
      hidden: off.has(n),
      borderColor: look.color(series.color),
      backgroundColor: look.color(series.color),
      pointBorderColor: look.surface,
      pointBorderWidth: 1.5,
      pointRadius: 4,
      pointHoverRadius: 6,
      borderWidth: 2.5,
      clip: 8,
      order: n,
    }));
    if (panel.limit) {
      sets.push({
        label: panel.limit.label,
        isLimit: true,
        data: [{ x: 0, y: panel.limit.value }, { x: data.x.max, y: panel.limit.value }],
        borderColor: look.text,
        borderDash: [5, 4],
        borderWidth: 1,
        pointRadius: 0,
        pointHoverRadius: 0,
        order: 99,
      });
    }
    return sets;
  }

  function element(tag, className, text) {
    const node = document.createElement(tag);
    node.className = className;
    if (text) node.textContent = text;
    return node;
  }

  function build(Chart, image, data) {
    const off = new Set(data.series.flatMap((series, n) => (series.hidden ? [n] : [])));
    const root = element("div", "chart");
    const legend = element("div", "chart__legend");
    const panels = element("div", "chart__panels" + (data.panels.length > 1 ? " chart__panels--grid" : ""));
    root.setAttribute("role", "group");
    root.setAttribute("aria-label", image.alt);
    root.append(legend, element("p", "chart__note", data.note), panels);

    const plots = data.panels.map((panel) => {
      const box = element("div", "chart__panel");
      const title = panel.limit ? panel.title + " (" + panel.limit.label + ")" : panel.title;
      const holder = element("div", "chart__plot");
      const canvas = document.createElement("canvas");
      canvas.setAttribute("role", "img");
      canvas.setAttribute("aria-label", panel.title + ". " + image.alt);
      holder.append(canvas);
      box.append(element("div", "chart__title", title), holder);
      panels.append(box);
      return { panel, canvas, chart: null };
    });

    const buttons = data.series.map((series, n) => {
      const button = element("button", "chart__key");
      button.type = "button";
      button.append(element("span", "chart__swatch"), series.name);
      button.addEventListener("click", () => {
        off.has(n) ? off.delete(n) : off.add(n);
        button.setAttribute("aria-pressed", String(!off.has(n)));
        for (const plot of plots) plot.chart.setDatasetVisibility(n, !off.has(n)), plot.chart.update();
      });
      button.setAttribute("aria-pressed", String(!off.has(n)));
      legend.append(button);
      return button;
    });

    function paint() {
      const look = theme();
      data.series.forEach((series, n) => buttons[n].style.setProperty("--chart-color", look.color(series.color)));
      for (const plot of plots) {
        plot.chart?.destroy();
        plot.chart = new Chart(plot.canvas, {
          type: "line",
          data: { datasets: datasets(plot.panel, data, off, look) },
          options: options(plot.panel, data, look),
        });
      }
    }

    image.replaceWith(root);
    try {
      paint();
    } catch (error) {
      root.replaceWith(image);
      throw error;
    }
    shown.push({ root, paint, destroy: () => plots.forEach((plot) => plot.chart?.destroy()) });
  }

  async function start() {
    shown = shown.filter((chart) => chart.root.isConnected || chart.destroy());
    for (const image of document.querySelectorAll("img[data-chart]")) {
      image.removeAttribute("data-chart");
      try {
        const response = await fetch(image.src.replace(/\.svg$/, ".json"));
        if (!response.ok) throw new Error("chart data: " + response.status);
        build(await loadLibrary(), image, await response.json());
      } catch (error) {
        console.warn("The chart stays an image:", error);
      }
    }
  }

  new MutationObserver(() => shown.forEach((chart) => chart.paint())).observe(document.body, {
    attributes: true,
    attributeFilter: ["data-md-color-scheme"],
  });
  // document$ emits on every page the theme loads without a full reload.
  if (window.document$) window.document$.subscribe(start);
  else if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", start);
  else start();
})();
