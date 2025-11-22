from fastapi import FastAPI, APIRouter, HTTPException, Depends, UploadFile, File, Form
from fastapi.responses import FileResponse, StreamingResponse
from fastapi.security import HTTPBearer, HTTPAuthorizationCredentials
from dotenv import load_dotenv
from starlette.middleware.cors import CORSMiddleware
from motor.motor_asyncio import AsyncIOMotorClient
import os
import logging
from pathlib import Path
from pydantic import BaseModel, Field, ConfigDict, EmailStr
from typing import List, Optional
import uuid
from datetime import datetime, timezone, timedelta
import bcrypt
import jwt
from reportlab.lib.pagesizes import letter
from reportlab.lib import colors
from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
from reportlab.platypus import SimpleDocTemplate, Table, TableStyle, Paragraph, Spacer, PageBreak
from reportlab.lib.units import inch
import io
import json
import shutil


ROOT_DIR = Path(__file__).parent
load_dotenv(ROOT_DIR / '.env')

# MongoDB connection
mongo_url = os.environ['MONGO_URL']
client = AsyncIOMotorClient(mongo_url)
db = client[os.environ['DB_NAME']]

# JWT Configuration
JWT_SECRET = os.environ.get('JWT_SECRET', 'your-secret-key-change-in-production')
JWT_ALGORITHM = 'HS256'
JWT_EXPIRATION_HOURS = 24

# File upload configuration
UPLOAD_DIR = ROOT_DIR / 'uploads'
UPLOAD_DIR.mkdir(exist_ok=True)

# Create the main app without a prefix
app = FastAPI()

# Create a router with the /api prefix
api_router = APIRouter(prefix="/api")

security = HTTPBearer()

# ==================== MODELS ====================

class User(BaseModel):
    model_config = ConfigDict(extra="ignore")
    
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    email: EmailStr
    name: str
    role: str  # creator, reviewer, approver
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class UserRegister(BaseModel):
    email: EmailStr
    password: str
    name: str
    role: str

class UserLogin(BaseModel):
    email: EmailStr
    password: str

class TokenResponse(BaseModel):
    token: str
    user: User

class MR(BaseModel):
    model_config = ConfigDict(extra="ignore")
    
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    mr_number: str
    title: str
    description: str
    creator_id: str
    creator_name: str
    current_status: str  # draft, submitted, under_review, reviewed, approved, rejected
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    updated_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

class MRCreate(BaseModel):
    title: str
    description: str

class MRUpdate(BaseModel):
    title: Optional[str] = None
    description: Optional[str] = None

class ActionLog(BaseModel):
    model_config = ConfigDict(extra="ignore")
    
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    mr_id: str
    action_type: str  # created, submitted, reviewed, approved, rejected, returned
    user_id: str
    username: str
    user_role: str
    timestamp: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    comments: Optional[str] = None
    status_from: Optional[str] = None
    status_to: str

class ActionRequest(BaseModel):
    action: str  # submit, review_approve, review_return, final_approve, final_reject
    comments: Optional[str] = None

class Attachment(BaseModel):
    model_config = ConfigDict(extra="ignore")
    
    id: str = Field(default_factory=lambda: str(uuid.uuid4()))
    mr_id: str
    filename: str
    file_path: str
    uploaded_by: str
    uploaded_by_name: str
    uploaded_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))

# ==================== AUTH HELPERS ====================

def hash_password(password: str) -> str:
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt()).decode('utf-8')

def verify_password(password: str, hashed: str) -> bool:
    return bcrypt.checkpw(password.encode('utf-8'), hashed.encode('utf-8'))

def create_token(user_id: str) -> str:
    expiration = datetime.now(timezone.utc) + timedelta(hours=JWT_EXPIRATION_HOURS)
    payload = {
        'user_id': user_id,
        'exp': expiration
    }
    return jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

async def get_current_user(credentials: HTTPAuthorizationCredentials = Depends(security)) -> User:
    try:
        token = credentials.credentials
        payload = jwt.decode(token, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        user_id = payload.get('user_id')
        
        user_doc = await db.users.find_one({'id': user_id}, {'_id': 0})
        if not user_doc:
            raise HTTPException(status_code=401, detail='User not found')
        
        return User(**user_doc)
    except jwt.ExpiredSignatureError:
        raise HTTPException(status_code=401, detail='Token expired')
    except jwt.InvalidTokenError:
        raise HTTPException(status_code=401, detail='Invalid token')

# ==================== AUTH ROUTES ====================

@api_router.post("/auth/register", response_model=TokenResponse)
async def register(input: UserRegister):
    # Check if user exists
    existing = await db.users.find_one({'email': input.email}, {'_id': 0})
    if existing:
        raise HTTPException(status_code=400, detail='Email already registered')
    
    # Validate role
    if input.role not in ['creator', 'reviewer', 'approver']:
        raise HTTPException(status_code=400, detail='Invalid role')
    
    # Create user
    user = User(
        email=input.email,
        name=input.name,
        role=input.role
    )
    
    user_doc = user.model_dump()
    user_doc['password_hash'] = hash_password(input.password)
    user_doc['created_at'] = user_doc['created_at'].isoformat()
    
    await db.users.insert_one(user_doc)
    
    token = create_token(user.id)
    return TokenResponse(token=token, user=user)

@api_router.post("/auth/login", response_model=TokenResponse)
async def login(input: UserLogin):
    user_doc = await db.users.find_one({'email': input.email}, {'_id': 0})
    if not user_doc:
        raise HTTPException(status_code=401, detail='Invalid credentials')
    
    if not verify_password(input.password, user_doc['password_hash']):
        raise HTTPException(status_code=401, detail='Invalid credentials')
    
    user = User(**user_doc)
    token = create_token(user.id)
    
    return TokenResponse(token=token, user=user)

@api_router.get("/auth/me", response_model=User)
async def get_me(current_user: User = Depends(get_current_user)):
    return current_user

# ==================== MR ROUTES ====================

@api_router.post("/mrs", response_model=MR)
async def create_mr(input: MRCreate, current_user: User = Depends(get_current_user)):
    # Generate MR number
    count = await db.mrs.count_documents({}) + 1
    mr_number = f"MR-{count:05d}"
    
    mr = MR(
        mr_number=mr_number,
        title=input.title,
        description=input.description,
        creator_id=current_user.id,
        creator_name=current_user.name,
        current_status='draft'
    )
    
    mr_doc = mr.model_dump()
    mr_doc['created_at'] = mr_doc['created_at'].isoformat()
    mr_doc['updated_at'] = mr_doc['updated_at'].isoformat()
    
    await db.mrs.insert_one(mr_doc)
    
    # Create action log
    log = ActionLog(
        mr_id=mr.id,
        action_type='created',
        user_id=current_user.id,
        username=current_user.name,
        user_role=current_user.role,
        status_from=None,
        status_to='draft',
        comments='MR created'
    )
    log_doc = log.model_dump()
    log_doc['timestamp'] = log_doc['timestamp'].isoformat()
    await db.action_logs.insert_one(log_doc)
    
    return mr

@api_router.get("/mrs", response_model=List[MR])
async def get_mrs(current_user: User = Depends(get_current_user)):
    # Filter based on role
    if current_user.role == 'creator':
        query = {'creator_id': current_user.id}
    else:
        # Reviewers and approvers see submitted MRs
        query = {'current_status': {'$in': ['submitted', 'under_review', 'reviewed', 'approved', 'rejected']}}
    
    mrs = await db.mrs.find(query, {'_id': 0}).sort('created_at', -1).to_list(1000)
    
    for mr in mrs:
        if isinstance(mr['created_at'], str):
            mr['created_at'] = datetime.fromisoformat(mr['created_at'])
        if isinstance(mr['updated_at'], str):
            mr['updated_at'] = datetime.fromisoformat(mr['updated_at'])
    
    return mrs

@api_router.get("/mrs/{mr_id}", response_model=MR)
async def get_mr(mr_id: str, current_user: User = Depends(get_current_user)):
    mr_doc = await db.mrs.find_one({'id': mr_id}, {'_id': 0})
    if not mr_doc:
        raise HTTPException(status_code=404, detail='MR not found')
    
    if isinstance(mr_doc['created_at'], str):
        mr_doc['created_at'] = datetime.fromisoformat(mr_doc['created_at'])
    if isinstance(mr_doc['updated_at'], str):
        mr_doc['updated_at'] = datetime.fromisoformat(mr_doc['updated_at'])
    
    return MR(**mr_doc)

@api_router.put("/mrs/{mr_id}", response_model=MR)
async def update_mr(mr_id: str, input: MRUpdate, current_user: User = Depends(get_current_user)):
    mr_doc = await db.mrs.find_one({'id': mr_id}, {'_id': 0})
    if not mr_doc:
        raise HTTPException(status_code=404, detail='MR not found')
    
    if mr_doc['creator_id'] != current_user.id:
        raise HTTPException(status_code=403, detail='Not authorized')
    
    if mr_doc['current_status'] != 'draft':
        raise HTTPException(status_code=400, detail='Can only edit draft MRs')
    
    update_data = {k: v for k, v in input.model_dump().items() if v is not None}
    update_data['updated_at'] = datetime.now(timezone.utc).isoformat()
    
    await db.mrs.update_one({'id': mr_id}, {'$set': update_data})
    
    updated_doc = await db.mrs.find_one({'id': mr_id}, {'_id': 0})
    if isinstance(updated_doc['created_at'], str):
        updated_doc['created_at'] = datetime.fromisoformat(updated_doc['created_at'])
    if isinstance(updated_doc['updated_at'], str):
        updated_doc['updated_at'] = datetime.fromisoformat(updated_doc['updated_at'])
    
    return MR(**updated_doc)

@api_router.delete("/mrs/{mr_id}")
async def delete_mr(mr_id: str, current_user: User = Depends(get_current_user)):
    mr_doc = await db.mrs.find_one({'id': mr_id}, {'_id': 0})
    if not mr_doc:
        raise HTTPException(status_code=404, detail='MR not found')
    
    if mr_doc['creator_id'] != current_user.id:
        raise HTTPException(status_code=403, detail='Not authorized')
    
    if mr_doc['current_status'] != 'draft':
        raise HTTPException(status_code=400, detail='Can only delete draft MRs')
    
    await db.mrs.delete_one({'id': mr_id})
    await db.action_logs.delete_many({'mr_id': mr_id})
    await db.attachments.delete_many({'mr_id': mr_id})
    
    return {'message': 'MR deleted successfully'}

# ==================== MR ACTIONS ====================

@api_router.post("/mrs/{mr_id}/action")
async def perform_action(mr_id: str, input: ActionRequest, current_user: User = Depends(get_current_user)):
    mr_doc = await db.mrs.find_one({'id': mr_id}, {'_id': 0})
    if not mr_doc:
        raise HTTPException(status_code=404, detail='MR not found')
    
    current_status = mr_doc['current_status']
    new_status = current_status
    action_type = input.action
    
    # Validate action based on role and status
    if input.action == 'submit':
        if current_user.role != 'creator' or mr_doc['creator_id'] != current_user.id:
            raise HTTPException(status_code=403, detail='Only creator can submit')
        if current_status != 'draft':
            raise HTTPException(status_code=400, detail='Can only submit draft MRs')
        new_status = 'submitted'
        action_type = 'submitted'
    
    elif input.action == 'review_approve':
        if current_user.role != 'reviewer':
            raise HTTPException(status_code=403, detail='Only reviewer can review')
        if current_status != 'submitted':
            raise HTTPException(status_code=400, detail='MR must be submitted for review')
        new_status = 'reviewed'
        action_type = 'reviewed'
    
    elif input.action == 'review_return':
        if current_user.role != 'reviewer':
            raise HTTPException(status_code=403, detail='Only reviewer can return')
        if current_status != 'submitted':
            raise HTTPException(status_code=400, detail='MR must be submitted for review')
        new_status = 'draft'
        action_type = 'returned'
    
    elif input.action == 'final_approve':
        if current_user.role != 'approver':
            raise HTTPException(status_code=403, detail='Only approver can approve')
        if current_status != 'reviewed':
            raise HTTPException(status_code=400, detail='MR must be reviewed first')
        new_status = 'approved'
        action_type = 'approved'
    
    elif input.action == 'final_reject':
        if current_user.role != 'approver':
            raise HTTPException(status_code=403, detail='Only approver can reject')
        if current_status != 'reviewed':
            raise HTTPException(status_code=400, detail='MR must be reviewed first')
        new_status = 'draft'
        action_type = 'rejected'
    
    else:
        raise HTTPException(status_code=400, detail='Invalid action')
    
    # Update MR status
    await db.mrs.update_one(
        {'id': mr_id},
        {'$set': {
            'current_status': new_status,
            'updated_at': datetime.now(timezone.utc).isoformat()
        }}
    )
    
    # Create action log
    log = ActionLog(
        mr_id=mr_id,
        action_type=action_type,
        user_id=current_user.id,
        username=current_user.name,
        user_role=current_user.role,
        status_from=current_status,
        status_to=new_status,
        comments=input.comments
    )
    log_doc = log.model_dump()
    log_doc['timestamp'] = log_doc['timestamp'].isoformat()
    await db.action_logs.insert_one(log_doc)
    
    return {'message': f'Action {action_type} performed successfully', 'new_status': new_status}

@api_router.get("/mrs/{mr_id}/logs", response_model=List[ActionLog])
async def get_mr_logs(mr_id: str, current_user: User = Depends(get_current_user)):
    logs = await db.action_logs.find({'mr_id': mr_id}, {'_id': 0}).sort('timestamp', 1).to_list(1000)
    
    for log in logs:
        if isinstance(log['timestamp'], str):
            log['timestamp'] = datetime.fromisoformat(log['timestamp'])
    
    return logs

# ==================== FILE UPLOAD ====================

@api_router.post("/mrs/{mr_id}/attachments", response_model=Attachment)
async def upload_attachment(
    mr_id: str,
    file: UploadFile = File(...),
    current_user: User = Depends(get_current_user)
):
    # Validate file type
    if not file.filename.endswith('.docx'):
        raise HTTPException(status_code=400, detail='Only .docx files are allowed')
    
    # Check MR exists
    mr_doc = await db.mrs.find_one({'id': mr_id}, {'_id': 0})
    if not mr_doc:
        raise HTTPException(status_code=404, detail='MR not found')
    
    # Save file
    file_id = str(uuid.uuid4())
    file_ext = Path(file.filename).suffix
    saved_filename = f"{file_id}{file_ext}"
    file_path = UPLOAD_DIR / saved_filename
    
    with open(file_path, 'wb') as f:
        shutil.copyfileobj(file.file, f)
    
    # Create attachment record
    attachment = Attachment(
        mr_id=mr_id,
        filename=file.filename,
        file_path=str(file_path),
        uploaded_by=current_user.id,
        uploaded_by_name=current_user.name
    )
    
    attachment_doc = attachment.model_dump()
    attachment_doc['uploaded_at'] = attachment_doc['uploaded_at'].isoformat()
    
    await db.attachments.insert_one(attachment_doc)
    
    return attachment

@api_router.get("/mrs/{mr_id}/attachments", response_model=List[Attachment])
async def get_attachments(mr_id: str, current_user: User = Depends(get_current_user)):
    attachments = await db.attachments.find({'mr_id': mr_id}, {'_id': 0}).to_list(1000)
    
    for att in attachments:
        if isinstance(att['uploaded_at'], str):
            att['uploaded_at'] = datetime.fromisoformat(att['uploaded_at'])
    
    return attachments

@api_router.get("/attachments/{attachment_id}/download")
async def download_attachment(attachment_id: str, current_user: User = Depends(get_current_user)):
    attachment_doc = await db.attachments.find_one({'id': attachment_id}, {'_id': 0})
    if not attachment_doc:
        raise HTTPException(status_code=404, detail='Attachment not found')
    
    file_path = Path(attachment_doc['file_path'])
    if not file_path.exists():
        raise HTTPException(status_code=404, detail='File not found on server')
    
    return FileResponse(file_path, filename=attachment_doc['filename'])

# ==================== PDF EXPORT ====================

@api_router.get("/mrs/{mr_id}/export/pdf")
async def export_mr_to_pdf(mr_id: str, current_user: User = Depends(get_current_user)):
    # Get MR
    mr_doc = await db.mrs.find_one({'id': mr_id}, {'_id': 0})
    if not mr_doc:
        raise HTTPException(status_code=404, detail='MR not found')
    
    # Get logs
    logs = await db.action_logs.find({'mr_id': mr_id}, {'_id': 0}).sort('timestamp', 1).to_list(1000)
    
    # Get attachments
    attachments = await db.attachments.find({'mr_id': mr_id}, {'_id': 0}).to_list(1000)
    
    # Create PDF
    buffer = io.BytesIO()
    doc = SimpleDocTemplate(buffer, pagesize=letter)
    story = []
    styles = getSampleStyleSheet()
    
    # Title
    title_style = ParagraphStyle(
        'CustomTitle',
        parent=styles['Heading1'],
        fontSize=24,
        textColor=colors.HexColor('#1a1a2e'),
        spaceAfter=12
    )
    story.append(Paragraph(f"Material Request: {mr_doc['mr_number']}", title_style))
    story.append(Spacer(1, 0.3*inch))
    
    # MR Details
    data = [
        ['Field', 'Value'],
        ['MR Number', mr_doc['mr_number']],
        ['Title', mr_doc['title']],
        ['Description', mr_doc['description']],
        ['Creator', mr_doc['creator_name']],
        ['Status', mr_doc['current_status'].upper()],
        ['Created', mr_doc['created_at'][:19] if isinstance(mr_doc['created_at'], str) else mr_doc['created_at'].strftime('%Y-%m-%d %H:%M:%S')],
        ['Updated', mr_doc['updated_at'][:19] if isinstance(mr_doc['updated_at'], str) else mr_doc['updated_at'].strftime('%Y-%m-%d %H:%M:%S')],
    ]
    
    table = Table(data, colWidths=[2*inch, 4*inch])
    table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4a5568')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, 0), 12),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    story.append(table)
    story.append(Spacer(1, 0.3*inch))
    
    # Action Logs
    story.append(Paragraph("Action History", styles['Heading2']))
    story.append(Spacer(1, 0.1*inch))
    
    log_data = [['Timestamp', 'User', 'Role', 'Action', 'Status', 'Comments']]
    for log in logs:
        timestamp = log['timestamp'][:19] if isinstance(log['timestamp'], str) else log['timestamp'].strftime('%Y-%m-%d %H:%M:%S')
        log_data.append([
            timestamp,
            log['username'],
            log['user_role'],
            log['action_type'],
            log['status_to'],
            log.get('comments', '') or ''
        ])
    
    log_table = Table(log_data, colWidths=[1.3*inch, 1*inch, 0.8*inch, 0.8*inch, 0.8*inch, 1.8*inch])
    log_table.setStyle(TableStyle([
        ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4a5568')),
        ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
        ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
        ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
        ('FONTSIZE', (0, 0), (-1, -1), 8),
        ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
        ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
        ('GRID', (0, 0), (-1, -1), 1, colors.black)
    ]))
    story.append(log_table)
    story.append(Spacer(1, 0.3*inch))
    
    # Attachments
    if attachments:
        story.append(Paragraph("Attachments", styles['Heading2']))
        story.append(Spacer(1, 0.1*inch))
        
        att_data = [['Filename', 'Uploaded By', 'Upload Date']]
        for att in attachments:
            upload_date = att['uploaded_at'][:19] if isinstance(att['uploaded_at'], str) else att['uploaded_at'].strftime('%Y-%m-%d %H:%M:%S')
            att_data.append([
                att['filename'],
                att['uploaded_by_name'],
                upload_date
            ])
        
        att_table = Table(att_data, colWidths=[3*inch, 2*inch, 1.5*inch])
        att_table.setStyle(TableStyle([
            ('BACKGROUND', (0, 0), (-1, 0), colors.HexColor('#4a5568')),
            ('TEXTCOLOR', (0, 0), (-1, 0), colors.whitesmoke),
            ('ALIGN', (0, 0), (-1, -1), 'LEFT'),
            ('FONTNAME', (0, 0), (-1, 0), 'Helvetica-Bold'),
            ('FONTSIZE', (0, 0), (-1, 0), 10),
            ('BOTTOMPADDING', (0, 0), (-1, 0), 12),
            ('BACKGROUND', (0, 1), (-1, -1), colors.beige),
            ('GRID', (0, 0), (-1, -1), 1, colors.black)
        ]))
        story.append(att_table)
    
    doc.build(story)
    buffer.seek(0)
    
    return StreamingResponse(
        buffer,
        media_type='application/pdf',
        headers={'Content-Disposition': f'attachment; filename="{mr_doc["mr_number"]}.pdf"'}
    )

# ==================== IMPORT/EXPORT FOR AIR-GAPPED ====================

@api_router.get("/export/all")
async def export_all_data(current_user: User = Depends(get_current_user)):
    """Export all MRs with logs and metadata for air-gapped transfer"""
    mrs = await db.mrs.find({}, {'_id': 0}).to_list(10000)
    logs = await db.action_logs.find({}, {'_id': 0}).to_list(10000)
    attachments = await db.attachments.find({}, {'_id': 0}).to_list(10000)
    
    export_data = {
        'export_date': datetime.now(timezone.utc).isoformat(),
        'exported_by': current_user.name,
        'mrs': mrs,
        'action_logs': logs,
        'attachments': attachments
    }
    
    buffer = io.BytesIO()
    buffer.write(json.dumps(export_data, indent=2, default=str).encode('utf-8'))
    buffer.seek(0)
    
    return StreamingResponse(
        buffer,
        media_type='application/json',
        headers={'Content-Disposition': 'attachment; filename="mr_export.json"'}
    )

@api_router.post("/import/data")
async def import_data(file: UploadFile = File(...), current_user: User = Depends(get_current_user)):
    """Import MRs and logs from another site"""
    content = await file.read()
    data = json.loads(content)
    
    imported_count = {'mrs': 0, 'logs': 0, 'attachments': 0}
    
    # Import MRs (skip duplicates)
    for mr in data.get('mrs', []):
        existing = await db.mrs.find_one({'id': mr['id']}, {'_id': 0})
        if not existing:
            await db.mrs.insert_one(mr)
            imported_count['mrs'] += 1
    
    # Import logs
    for log in data.get('action_logs', []):
        existing = await db.action_logs.find_one({'id': log['id']}, {'_id': 0})
        if not existing:
            await db.action_logs.insert_one(log)
            imported_count['logs'] += 1
    
    # Import attachment metadata (files need manual transfer)
    for att in data.get('attachments', []):
        existing = await db.attachments.find_one({'id': att['id']}, {'_id': 0})
        if not existing:
            await db.attachments.insert_one(att)
            imported_count['attachments'] += 1
    
    return {
        'message': 'Import completed',
        'imported': imported_count
    }

# ==================== STATS ====================

@api_router.get("/stats")
async def get_stats(current_user: User = Depends(get_current_user)):
    total_mrs = await db.mrs.count_documents({})
    draft = await db.mrs.count_documents({'current_status': 'draft'})
    submitted = await db.mrs.count_documents({'current_status': 'submitted'})
    reviewed = await db.mrs.count_documents({'current_status': 'reviewed'})
    approved = await db.mrs.count_documents({'current_status': 'approved'})
    rejected = await db.mrs.count_documents({'current_status': 'rejected'})
    
    if current_user.role == 'creator':
        my_mrs = await db.mrs.count_documents({'creator_id': current_user.id})
    else:
        my_mrs = total_mrs
    
    return {
        'total_mrs': total_mrs,
        'my_mrs': my_mrs,
        'by_status': {
            'draft': draft,
            'submitted': submitted,
            'reviewed': reviewed,
            'approved': approved,
            'rejected': rejected
        }
    }

# Include the router in the main app
app.include_router(api_router)

app.add_middleware(
    CORSMiddleware,
    allow_credentials=True,
    allow_origins=os.environ.get('CORS_ORIGINS', '*').split(','),
    allow_methods=["*"],
    allow_headers=["*"],
)

# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

@app.on_event("shutdown")
async def shutdown_db_client():
    client.close()
