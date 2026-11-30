"""Render measured MLX training metrics as a log-scale SVG loss curve."""

from __future__ import annotations

import argparse
import html
import json
import math
from pathlib import Path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("metrics", type=Path)
    parser.add_argument("--out", type=Path)
    args = parser.parse_args()
    metrics = json.loads(args.metrics.read_text(encoding="utf-8"))
    series = []
    for name, key, loss_key, color in (
        ("train", "train_loss_curve", "train_loss", "#1570c5"),
        ("validation", "val_loss_curve", "val_loss", "#d94f3d"),
    ):
        points = []
        for row in metrics.get(key, []):
            iteration = float(row.get("iteration", row.get("iter", len(points) + 1)))
            loss = float(row[loss_key])
            if math.isfinite(loss) and loss > 0:
                points.append((iteration, loss))
        series.append((name, points, color))
    values = [point for _, points, _ in series for point in points]
    if not values:
        raise ValueError("No positive finite losses in metrics")
    width, height, margin = 960, 560, 80
    max_iteration = max(iteration for iteration, _ in values) or 1
    min_loss = min(loss for _, loss in values)
    max_loss = max(loss for _, loss in values)
    log_min, log_max = math.log10(min_loss), math.log10(max_loss)
    span = log_max - log_min or 1.0

    def xy(iteration: float, loss: float) -> tuple[float, float]:
        x = margin + iteration / max_iteration * (width - 2 * margin)
        y = height - margin - (math.log10(loss) - log_min) / span * (height - 2 * margin)
        return x, y

    model = html.escape(metrics.get("model_base", "unknown"))
    svg = [
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}">',
        '<rect width="100%" height="100%" fill="#ffffff"/>',
        '<style>text{font-family:-apple-system,sans-serif;fill:#1c2940}.grid{stroke:#d7deeb;stroke-width:1}.train{fill:none;stroke-width:2.5}</style>',
        f'<text x="{margin}" y="32" font-size="20" font-weight="600">Measured QLoRA loss — {model}</text>',
        f'<text x="{margin}" y="54" font-size="12">seed={metrics.get("seed")} | adapter SHA-256={html.escape(metrics.get("adapter_sha256", ""))}</text>',
        f'<text x="{margin}" y="72" font-size="12">Log scale; silver validation labels. Loss is not verdict/safety accuracy.</text>',
    ]
    for iteration in range(0, int(max_iteration) + 1, 25):
        x, _ = xy(iteration, max_loss)
        svg.append(f'<line class="grid" x1="{x:.2f}" x2="{x:.2f}" y1="{margin}" y2="{height-margin}"/>')
        svg.append(f'<text x="{x:.2f}" y="{height-margin+24}" text-anchor="middle" font-size="12">{iteration}</text>')
    for exponent in range(math.floor(log_min), math.ceil(log_max) + 1):
        loss = 10.0 ** exponent
        _, y = xy(0, loss)
        svg.append(f'<line class="grid" x1="{margin}" x2="{width-margin}" y1="{y:.2f}" y2="{y:.2f}"/>')
        svg.append(f'<text x="{margin-12}" y="{y+4:.2f}" text-anchor="end" font-size="12">{loss:g}</text>')
    for index, (name, points, color) in enumerate(series):
        coords = " ".join(f"{x:.2f},{y:.2f}" for x, y in (xy(iteration, loss) for iteration, loss in points))
        svg.append(f'<polyline class="train" stroke="{color}" points="{coords}"/>')
        svg.append(f'<line x1="{width-260}" x2="{width-225}" y1="{95+index*24}" y2="{95+index*24}" stroke="{color}" stroke-width="3"/>')
        svg.append(f'<text x="{width-215}" y="{100+index*24}" font-size="13">{name} (n={len(points)})</text>')
    svg.append(f'<text x="{width/2}" y="{height-15}" text-anchor="middle" font-size="13">Optimizer iteration</text>')
    svg.append(f'<text x="20" y="{height/2}" text-anchor="middle" font-size="13" transform="rotate(-90 20 {height/2})">Loss (log10)</text>')
    svg.append('</svg>')
    output = args.out or args.metrics.with_name("training_losses.svg")
    output.write_text("\n".join(svg), encoding="utf-8")
    print(output)


if __name__ == "__main__":
    main()
