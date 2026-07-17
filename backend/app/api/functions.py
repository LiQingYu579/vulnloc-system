from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.database import get_db
from app.models import Function, SourceFile
from app.schemas import FunctionDetail

router = APIRouter(prefix="/functions", tags=["functions"])


@router.get("/{function_id}", response_model=FunctionDetail)
def get_function(function_id: int, db: Session = Depends(get_db)) -> FunctionDetail:
    row = db.execute(
        select(Function, SourceFile.file_path)
        .join(SourceFile, SourceFile.id == Function.source_file_id)
        .where(Function.id == function_id)
    ).one_or_none()
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="函数不存在")
    function, file_path = row
    return FunctionDetail(
        id=function.id,
        project_id=function.project_id,
        source_file_id=function.source_file_id,
        name=function.name,
        qualified_name=function.qualified_name,
        signature=function.signature,
        return_type=function.return_type,
        language=function.language,
        file_path=file_path,
        start_line=function.start_line,
        end_line=function.end_line,
        start_column=function.start_column,
        end_column=function.end_column,
        start_byte=function.start_byte,
        end_byte=function.end_byte,
        line_count=function.line_count,
        code=function.code,
        code_sha256=function.code_sha256,
        parse_status=function.parse_status,
        created_at=function.created_at,
    )
