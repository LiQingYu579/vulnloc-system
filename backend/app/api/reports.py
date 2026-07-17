import csv
import html
import io
import json
from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException
from fastapi.encoders import jsonable_encoder
from fastapi.responses import HTMLResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Function, StaticFinding
from app.services.audit_service import record_event
from app.services.report_service import build_project_report

router = APIRouter(prefix="/projects/{project_id}", tags=["reports"])


def _report_or_404(db: Session, project_id: int) -> dict:
    report = build_project_report(db, project_id)
    if report is None: raise HTTPException(404, "项目不存在")
    return report


def _safe_cell(value) -> str:
    text = "" if value is None else str(value)
    if text.startswith(("=", "+", "-", "@")):
        return "'" + text
    return text


@router.get("/report")
def project_report(project_id: int, db: Session = Depends(get_db)):
    return _report_or_404(db, project_id)


@router.get("/report/export.json")
def export_report(project_id: int, db: Session = Depends(get_db)):
    report = _report_or_404(db, project_id)
    filename = f"vulnloc-project-{project_id}-report.json"
    body = json.dumps(jsonable_encoder(report), ensure_ascii=False, indent=2).encode("utf-8")
    record_event(db, "report", "export_json", "succeeded", "导出项目综合分析报告 JSON",
                 project_id=project_id, entity_type="project", entity_id=project_id,
                 context={"format": "json"})
    return Response(body, media_type="application/json; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


@router.get("/findings/export.csv")
def export_findings(project_id: int, db: Session = Depends(get_db)):
    report = _report_or_404(db, project_id)
    output = io.StringIO(newline="")
    fields = ["severity", "rule_id", "message", "file_path", "function_name", "start_line", "end_line", "confidence"]
    writer = csv.DictWriter(output, fieldnames=fields, lineterminator="\r\n")
    writer.writeheader()
    rows = db.execute(select(StaticFinding, Function.name).outerjoin(Function, Function.id == StaticFinding.function_id)
                      .where(StaticFinding.project_id == project_id)
                      .order_by(StaticFinding.created_at.desc(), StaticFinding.id.desc())).all()
    for finding, function_name in rows:
        item = {"severity": finding.severity, "rule_id": finding.rule_id, "message": finding.message,
                "file_path": finding.file_path, "function_name": function_name,
                "start_line": finding.start_line, "end_line": finding.end_line, "confidence": finding.confidence}
        writer.writerow({key: _safe_cell(item.get(key)) for key in fields})
    body = b"\xef\xbb\xbf" + output.getvalue().encode("utf-8")
    record_event(db, "report", "export_findings_csv", "succeeded", "导出 Semgrep 发现 CSV",
                 project_id=project_id, entity_type="project", entity_id=project_id,
                 context={"format": "csv", "finding_count": len(rows)})
    return Response(body, media_type="text/csv; charset=utf-8",
                    headers={"Content-Disposition": f'attachment; filename="vulnloc-project-{project_id}-findings.csv"'})


@router.get("/report/print", response_class=HTMLResponse)
def print_report(project_id: int, db: Session = Depends(get_db)):
    report = _report_or_404(db, project_id)
    project = report["project"]
    findings = "".join(f"<tr><td>{html.escape(str(x['severity']))}</td><td>{html.escape(x['rule_id'])}</td><td>{html.escape(x['file_path'])}:{x['start_line']}</td><td>{html.escape(x['message'])}</td></tr>" for x in report["top_findings"])
    rankings = "".join(f"<tr><td>{x['rank']}</td><td>{html.escape(x['function_name'])}</td><td>{html.escape(x['file_path'])}</td><td>{x['risk_score']:.4f}</td></tr>" for x in report["top_ranked_functions"])
    pa = report["pa_srank_pipeline_status"]
    body = f"""<!doctype html><html lang='zh-CN'><head><meta charset='utf-8'><title>项目分析报告</title>
<style>body{{font:14px Arial;margin:36px;color:#222}}table{{width:100%;border-collapse:collapse;margin:16px 0}}th,td{{border:1px solid #bbb;padding:7px;text-align:left}}.note{{padding:12px;background:#f3f4f6}}@media print{{button{{display:none}}}}</style></head><body>
<button onclick='window.print()'>打印 / 另存为 PDF</button><h1>{html.escape(project['name'])} 综合分析报告</h1>
<p>生成时间：{report['generated_at'].isoformat()}　应用版本：{html.escape(report['app_version'])}</p>
<p>源文件：{report['source_summary']['source_file_count']}　函数：{report['function_summary']['function_count']}</p>
<h2>Top 风险发现</h2><table><tr><th>级别</th><th>规则</th><th>位置</th><th>消息</th></tr>{findings}</table>
<h2>Top-K 函数风险排序</h2><table><tr><th>排名</th><th>函数</th><th>文件</th><th>risk_score</th></tr>{rankings}</table>
<p>PA-SRank：{html.escape(pa['lifecycle_state'])}（execution_enabled={str(pa['execution_enabled']).lower()}）</p>
<div class='note'>风险排序分数不是漏洞概率；结果仅用于辅助安全审计，不能替代人工确认。Semgrep 可能存在误报和漏报。</div></body></html>"""
    record_event(db, "report", "open_print", "succeeded", "打开项目打印报告",
                 project_id=project_id, entity_type="project", entity_id=project_id,
                 context={"format": "html"})
    return HTMLResponse(body)
