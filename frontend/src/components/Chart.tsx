import { useEffect, useRef } from "react";
import Plotly from "plotly.js-basic-dist-min";
import type { Data, Layout } from "plotly.js";
export default function Chart({
  data,
  threshold,
  yTitle,
  height = 220,
}: {
  data: Data[];
  threshold?: number;
  yTitle?: string;
  height?: number;
}) {
  const node = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!node.current) return;
    const layout: Partial<Layout> = {
      height,
      margin: { l: 52, r: 18, t: 14, b: 37 },
      paper_bgcolor: "#fff",
      plot_bgcolor: "#fff",
      font: { family: "Arial, sans-serif", size: 11, color: "#757575" },
      showlegend: false,
      hovermode: "x unified",
      xaxis: {
        showgrid: false,
        zeroline: false,
        tickformat: "%H:%M",
        nticks: 7,
        fixedrange: true,
      },
      yaxis: {
        gridcolor: "#eeeeee",
        zeroline: false,
        title: { text: yTitle, font: { size: 10 } },
        rangemode: "tozero",
        fixedrange: true,
      },
      ...(threshold !== undefined
        ? {
            yaxis: {
              range: [0, 1.05],
              gridcolor: "#eee",
              tickformat: ".1f",
              fixedrange: true,
            },
            shapes: [
              {
                type: "line",
                xref: "paper",
                x0: 0,
                x1: 1,
                y0: threshold,
                y1: threshold,
                line: { color: "#c53934", width: 1, dash: "dash" },
              },
            ],
          }
        : {}),
    };
    void Plotly.react(node.current, data, layout, {
      displayModeBar: false,
      responsive: true,
    });
  }, [data, threshold, yTitle, height]);
  useEffect(() => {
    const element = node.current;
    const observer = new ResizeObserver(() => {
      if (element) void Plotly.Plots.resize(element);
    });
    if (element) observer.observe(element);
    return () => {
      observer.disconnect();
      if (element) Plotly.purge(element);
    };
  }, []);
  return (
    <div
      ref={node}
      role="img"
      aria-label={
        yTitle
          ? `${yTitle} over the last five minutes`
          : "Anomaly scores and detection threshold"
      }
      className="chart"
    />
  );
}
