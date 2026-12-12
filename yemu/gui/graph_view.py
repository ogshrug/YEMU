"""
The report's process graph (yemu/core/process_graph.py), drawn in columns: each spawn one column further, the files
a process dropped and the hosts it reached to its right. Labels are guest strings: QGraphicsSimpleTextItem draws
plain text only, cut to MAX_LABEL. Clicking a node emits node_clicked(kind, value) so the page can filter events.
"""

import re

from PySide6.QtCore import QPointF, QRectF, Qt, Signal
from PySide6.QtGui import QBrush, QColor, QPainter, QPainterPath, QPen, QPolygonF
from PySide6.QtWidgets import (
    QGraphicsItem,
    QGraphicsPathItem,
    QGraphicsScene,
    QGraphicsSimpleTextItem,
    QGraphicsView,
)

from yemu.core import process_graph
from yemu.gui import theme

COL_W, ROW_H, NODE_W, NODE_H = 120, 44, 220, 32  # columns overlap: a child sits right of and below its parent
MAX_LABEL = 28
EDGE_STYLES = {  # kind -> (palette key or colour, dashed)
    "spawn": ("muted", False),
    "inject": (theme.VERDICT_COLORS["malicious"], False),
    "drop": (theme.VERDICT_COLORS["suspicious"], True),
    "ran": (theme.VERDICT_COLORS["malicious"], True),
    "connect": (theme.VERDICT_COLORS["manual"], True),
}
NODE_TAGS = {"process": "", "file": "file  ", "host": "host  "}


_CONTROL = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029\u202a-\u202e\u2066-\u2069]")


def _short(text):
    text = _CONTROL.sub(" ", str(text))
    return text if len(text) <= MAX_LABEL else text[: MAX_LABEL - 1] + "…"


class _Node(QGraphicsPathItem):
    def __init__(self, node, rect, colors, font):
        path = QPainterPath()
        radius = NODE_H / 2 if node["kind"] == "host" else (theme.RADIUS * 2 if node["kind"] == "process" else 0)
        path.addRoundedRect(rect, radius, radius)
        super().__init__(path)
        self.node = node
        border = colors["accent_line"] if node["kind"] == "process" else colors["muted"]
        pen = QPen(QColor(border), 1.5)
        if node["kind"] == "file":
            pen.setStyle(Qt.PenStyle.DashLine)
        self.setPen(pen)
        self.setBrush(QBrush(QColor(colors["field"] if node["kind"] == "process" else colors["surface"])))
        self.setCursor(Qt.CursorShape.PointingHandCursor)
        self.setFlag(QGraphicsItem.GraphicsItemFlag.ItemIsSelectable)
        text = QGraphicsSimpleTextItem(NODE_TAGS[node["kind"]] + _short(node["label"]), self)
        text.setFont(font)
        text.setBrush(QBrush(QColor(colors["text"])))
        box = text.boundingRect()
        text.setPos(rect.center().x() - box.width() / 2, rect.center().y() - box.height() / 2)


class ProcessGraphView(QGraphicsView):
    node_clicked = Signal(str, str)  # kind ("process", "file", "host"), value (PID, path, address)

    def __init__(self, colors, parent=None):
        super().__init__(parent)
        self.colors = colors
        self.setScene(QGraphicsScene(self))
        self.setRenderHint(QPainter.RenderHint.Antialiasing)
        self.setDragMode(QGraphicsView.DragMode.ScrollHandDrag)
        self.setAlignment(Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignTop)
        self.nodes: dict[str, _Node] = {}
        self.graph: dict = {"nodes": [], "edges": [], "truncated": 0}

    def set_graph(self, graph):
        self.graph = graph
        scene = self.scene()
        scene.clear()
        self.nodes = {}
        by_id = {n["id"]: n for n in graph["nodes"]}
        for nid, col, row in process_graph.layout(graph):
            rect = QRectF(col * COL_W, row * ROW_H, NODE_W, NODE_H)
            item = _Node(by_id[nid], rect, self.colors, self.font())
            item.setZValue(1)
            scene.addItem(item)
            self.nodes[nid] = item
        for edge in graph["edges"]:
            src, dst = self.nodes.get(edge["src"]), self.nodes.get(edge["dst"])
            if src and dst:
                scene.addItem(self._edge(src, dst, edge["kind"]))
        scene.setSceneRect(scene.itemsBoundingRect().adjusted(-12, -12, 12, 12))

    def _edge(self, src, dst, kind):
        name, dashed = EDGE_STYLES.get(kind, ("muted", False))
        color = QColor(self.colors.get(name, name))
        a, b = src.sceneBoundingRect(), dst.sceneBoundingRect()
        if b.top() > a.bottom() and b.left() > a.left():  # down the tree: an elbow into the child's left side
            x = min(a.left() + 16 + 8 * (src.node["kind"] != "process"), b.left() - 10)
            start, end = QPointF(x, a.bottom()), QPointF(b.left(), b.center().y())
            path = QPainterPath(start)
            path.lineTo(x, end.y() - 6)
            path.quadTo(x, end.y(), x + 6, end.y())
            path.lineTo(end)
        else:  # anything else (up the tree, the same row): out of the right side and back in
            start, end = QPointF(a.right(), a.center().y()), QPointF(b.right(), b.center().y())
            reach = max(start.x(), end.x()) + 40
            path = QPainterPath(start)
            path.cubicTo(QPointF(reach, start.y()), QPointF(reach, end.y()), end)
        pen = QPen(color, 1.6)
        if dashed:
            pen.setStyle(Qt.PenStyle.DashLine)
        line = QGraphicsPathItem(path)
        line.setPen(pen)
        line.setToolTip(kind)
        # the arrowhead
        angle = path.angleAtPercent(1)
        head = QPolygonF([QPointF(0, 0), QPointF(-9, -4.5), QPointF(-9, 4.5)])
        arrow = QGraphicsPathItem(line)
        hp = QPainterPath()
        hp.addPolygon(head)
        hp.closeSubpath()
        arrow.setPath(hp)
        arrow.setBrush(QBrush(color))
        arrow.setPen(QPen(Qt.PenStyle.NoPen))
        arrow.setPos(end)
        arrow.setRotation(-angle)
        line.kind = kind  # type: ignore[attr-defined]
        return line

    def mousePressEvent(self, event):
        item = self.itemAt(event.position().toPoint())
        while item is not None and not isinstance(item, _Node):
            item = item.parentItem()
        if isinstance(item, _Node):
            self.click(item.node["id"])
        super().mousePressEvent(event)

    def click(self, node_id):
        kind, _, value = node_id.partition(":")
        name = {"p": "process", "f": "file", "h": "host"}.get(kind, kind)
        if name == "host":
            value = value.rsplit(":", 1)[0] if value.count(":") == 1 else value
        self.node_clicked.emit(name, value)
