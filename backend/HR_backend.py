"""
WorkZen - Flask backend (single-file example)
- SQLAlchemy models that mirror the provided PostgreSQL schema
- JWT Authentication (flask-jwt-extended)
- Basic role checks and audit logging
- Implements the requested API routes

Notes:
- Configure DATABASE_URL env var or edit the default below
- This is a starting point: in production you'd split into modules, add migrations,
  add stronger password hashing (werkzeug.generate_password_hash used here),
  proper error handling, input validation, rate-limiting, testing, etc.

Run:
    pip install flask flask_sqlalchemy psycopg2-binary flask-jwt-extended
    export DATABASE_URL="postgresql://user:pass@localhost:5432/workzen"
    python workzen_flask_backend.py

"""

from datetime import datetime, timedelta, date
import os
from functools import wraps
from decimal import Decimal

from flask import Flask, request, jsonify, abort
from flask_sqlalchemy import SQLAlchemy
from flask_jwt_extended import (
    JWTManager, create_access_token, jwt_required, get_jwt_identity
)
from werkzeug.security import generate_password_hash, check_password_hash

# --- Config
DATABASE_URL = os.getenv('DATABASE_URL', 'postgresql://postgres:postgres@localhost:5432/workzen')
SECRET_KEY = os.getenv('SECRET_KEY', 'super-secret-key')
ACCESS_TOKEN_EXPIRES = int(os.getenv('ACCESS_TOKEN_EXPIRES_MIN', '60'))  # minutes

app = Flask(__name__)
app.config['SQLALCHEMY_DATABASE_URI'] = DATABASE_URL
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False
app.config['JWT_SECRET_KEY'] = SECRET_KEY
app.config['JWT_ACCESS_TOKEN_EXPIRES'] = timedelta(minutes=ACCESS_TOKEN_EXPIRES)

db = SQLAlchemy(app)
jwt = JWTManager(app)

# --- Models (simplified mapping to provided schema)
class User(db.Model):
    __tablename__ = 'users'
    id = db.Column(db.Integer, primary_key=True)
    email = db.Column(db.String(255), unique=True, nullable=False)
    password_hash = db.Column(db.String(255), nullable=False)
    role = db.Column(db.String(50), nullable=False)
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

    employee = db.relationship('Employee', backref='user', uselist=False)

    def check_password(self, raw):
        return check_password_hash(self.password_hash, raw)

    def to_dict(self):
        return {
            'id': self.id,
            'email': self.email,
            'role': self.role,
            'created_at': self.created_at.isoformat()
        }

class Employee(db.Model):
    __tablename__ = 'employees'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id', ondelete='CASCADE'))
    department = db.Column(db.String(100))
    designation = db.Column(db.String(100))
    basic_salary = db.Column(db.Numeric(10,2))
    date_of_joining = db.Column(db.Date)
    status = db.Column(db.String(50), default='active')

    def to_dict(self):
        return {
            'id': self.id,
            'user_id': self.user_id,
            'department': self.department,
            'designation': self.designation,
            'basic_salary': float(self.basic_salary) if self.basic_salary is not None else None,
            'date_of_joining': self.date_of_joining.isoformat() if self.date_of_joining else None,
            'status': self.status
        }

class Role(db.Model):
    __tablename__ = 'roles'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(50), unique=True, nullable=False)

class Permission(db.Model):
    __tablename__ = 'permissions'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)

class RolePermission(db.Model):
    __tablename__ = 'role_permissions'
    id = db.Column(db.Integer, primary_key=True)
    role_id = db.Column(db.Integer, db.ForeignKey('roles.id', ondelete='CASCADE'))
    permission_id = db.Column(db.Integer, db.ForeignKey('permissions.id', ondelete='CASCADE'))

class AttendancePunch(db.Model):
    __tablename__ = 'attendance_punches'
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.Integer, db.ForeignKey('employees.id', ondelete='CASCADE'))
    punch_type = db.Column(db.String(10))  # 'in' or 'out'
    timestamp = db.Column(db.DateTime, nullable=False)

class AttendanceDay(db.Model):
    __tablename__ = 'attendance_days'
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.Integer, db.ForeignKey('employees.id'))
    date = db.Column(db.Date, nullable=False)
    total_work_hours = db.Column(db.Numeric(5,2))
    status = db.Column(db.String(20))

class LeaveType(db.Model):
    __tablename__ = 'leave_types'
    id = db.Column(db.Integer, primary_key=True)
    name = db.Column(db.String(100), unique=True, nullable=False)
    accrual_policy = db.Column(db.String(100))

class Leave(db.Model):
    __tablename__ = 'leaves'
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.Integer, db.ForeignKey('employees.id'))
    leave_type_id = db.Column(db.Integer, db.ForeignKey('leave_types.id'))
    start_date = db.Column(db.Date)
    end_date = db.Column(db.Date)
    status = db.Column(db.String(20))  # Pending, Approved, Rejected
    approved_by = db.Column(db.Integer, db.ForeignKey('employees.id'))

class SalaryComponent(db.Model):
    __tablename__ = 'salary_components'
    id = db.Column(db.Integer, primary_key=True)
    code = db.Column(db.String(20), unique=True, nullable=False)
    name = db.Column(db.String(100))
    type = db.Column(db.String(20))
    calc_formula = db.Column(db.Text)

class EmployeeSalary(db.Model):
    __tablename__ = 'employee_salary'
    id = db.Column(db.Integer, primary_key=True)
    employee_id = db.Column(db.Integer, db.ForeignKey('employees.id'))
    component_id = db.Column(db.Integer, db.ForeignKey('salary_components.id'))
    amount = db.Column(db.Numeric(10,2))
    effective_from = db.Column(db.Date)

class Payrun(db.Model):
    __tablename__ = 'payruns'
    id = db.Column(db.Integer, primary_key=True)
    month = db.Column(db.String(20))
    status = db.Column(db.String(20))
    totals = db.Column(db.Numeric(12,2))

class Payslip(db.Model):
    __tablename__ = 'payslips'
    id = db.Column(db.Integer, primary_key=True)
    payrun_id = db.Column(db.Integer, db.ForeignKey('payruns.id'))
    employee_id = db.Column(db.Integer, db.ForeignKey('employees.id'))
    details = db.Column(db.JSON)
    net_pay = db.Column(db.Numeric(10,2))

class PayrollDeduction(db.Model):
    __tablename__ = 'payroll_deductions'
    id = db.Column(db.Integer, primary_key=True)
    payslip_id = db.Column(db.Integer, db.ForeignKey('payslips.id'))
    code = db.Column(db.String(20))
    amount = db.Column(db.Numeric(10,2))

class AuditLog(db.Model):
    __tablename__ = 'audit_logs'
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey('users.id'))
    action = db.Column(db.String(255))
    object_type = db.Column(db.String(100))
    created_at = db.Column(db.DateTime, default=datetime.utcnow)

class CompanySetting(db.Model):
    __tablename__ = 'company_settings'
    id = db.Column(db.Integer, primary_key=True)
    key = db.Column(db.String(100), unique=True)
    value = db.Column(db.Text)

# --- Helpers

def record_audit(user_id, action, object_type=None):
    log = AuditLog(user_id=user_id, action=action, object_type=object_type)
    db.session.add(log)
    db.session.commit()


def role_required(roles):
    if not isinstance(roles, (list, tuple, set)):
        roles = [roles]
    def decorator(fn):
        @wraps(fn)
        @jwt_required()
        def wrapper(*args, **kwargs):
            user_id = get_jwt_identity()
            user = User.query.get(user_id)
            if not user or user.role not in roles:
                return jsonify({'msg': 'Forbidden, insufficient role'}), 403
            return fn(*args, **kwargs)
        return wrapper
    return decorator

# --- Auth Endpoints
@app.route('/api/auth/register', methods=['POST'])
def register():
    data = request.get_json() or {}
    email = data.get('email')
    password = data.get('password')
    role = data.get('role', 'employee')
    if not email or not password:
        return jsonify({'msg': 'email and password required'}), 400
    if User.query.filter_by(email=email).first():
        return jsonify({'msg': 'email already exists'}), 400
    hashed = generate_password_hash(password)
    user = User(email=email, password_hash=hashed, role=role)
    db.session.add(user)
    db.session.commit()
    # optionally create empty employee row for non-admins
    if role == 'employee':
        emp = Employee(user_id=user.id)
        db.session.add(emp)
        db.session.commit()
    record_audit(user.id, 'Registered new user', 'User')
    return jsonify({'msg': 'registered', 'user': user.to_dict()}), 201

@app.route('/api/auth/login', methods=['POST'])
def login():
    data = request.get_json() or {}
    email = data.get('email')
    password = data.get('password')
    
    if not email or not password:
        return jsonify({'msg': 'email and password required'}), 400

    user = User.query.filter_by(email=email).first()
    if not user or not user.check_password(password):
        return jsonify({'msg': 'invalid credentials'}), 401

    # ✅ Convert user.id to string before creating token
    access_token = create_access_token(identity=str(user.id))

    record_audit(user.id, 'Logged in', 'Auth')

    return jsonify({
        'access_token': access_token,
        'user': user.to_dict()
    }), 200


@app.route('/api/users/me', methods=['GET'])
@jwt_required()
def users_me():
    user_id = get_jwt_identity()
    
    # Convert user_id to integer (safe even if it's already int)
    try:
        user_id = int(user_id)
    except ValueError:
        return jsonify({'msg': 'Invalid user ID in token'}), 400

    user = User.query.get(user_id)
    if not user:
        return jsonify({'msg': 'User not found'}), 404

    emp = None
    if hasattr(user, 'employee') and user.employee:
        emp = user.employee.to_dict()
    
    return jsonify({'user': user.to_dict(), 'employee': emp}), 200


# --- Employees
@app.route('/api/employees', methods=['GET', 'POST'])
@jwt_required()
def employees_list_create():
    if request.method == 'GET':
        employees = Employee.query.all()
        return jsonify([e.to_dict() for e in employees])
    data = request.get_json() or {}
    # Only HR or admin can create employees
    user = User.query.get(get_jwt_identity())
    if user.role not in ('admin', 'hr'):
        return jsonify({'msg': 'Forbidden'}), 403
    user_id = data.get('user_id')
    emp = Employee(
        user_id=user_id,
        department=data.get('department'),
        designation=data.get('designation'),
        basic_salary=Decimal(str(data.get('basic_salary'))) if data.get('basic_salary') else None,
        date_of_joining=datetime.strptime(data['date_of_joining'], '%Y-%m-%d').date() if data.get('date_of_joining') else None,
        status=data.get('status', 'active')
    )
    db.session.add(emp)
    db.session.commit()
    record_audit(user.id, f'Created employee {emp.id}', 'Employee')
    return jsonify(emp.to_dict()), 201

@app.route('/api/employees/<int:emp_id>', methods=['GET'])
@jwt_required()
def employee_get(emp_id):
    emp = Employee.query.get(emp_id)
    if not emp:
        return jsonify({'msg': 'Not found'}), 404
    return jsonify(emp.to_dict())

# --- Attendance
@app.route('/api/attendance/punch', methods=['POST'])
@jwt_required()
def attendance_punch():
    data = request.get_json() or {}
    punch_type = data.get('punch_type')
    if punch_type not in ('in', 'out'):
        return jsonify({'msg': "punch_type must be 'in' or 'out'"}), 400

    # ✅ Ensure identity is int
    user_id = int(get_jwt_identity())
    user = User.query.get(user_id)

    # ✅ Check employee linkage
    if not user or not user.employee:
        return jsonify({'msg': 'employee record required'}), 400

    ts = data.get('timestamp')
    timestamp = datetime.fromisoformat(ts) if ts else datetime.utcnow()

    # ✅ Record punch
    p = AttendancePunch(
        employee_id=user.employee.id,
        punch_type=punch_type,
        timestamp=timestamp
    )
    db.session.add(p)
    db.session.commit()

    # ✅ Calculate total hours for the day
    p_date = timestamp.date()
    punches = (
        AttendancePunch.query
        .filter_by(employee_id=user.employee.id)
        .filter(db.func.date(AttendancePunch.timestamp) == p_date)
        .order_by(AttendancePunch.timestamp)
        .all()
    )
    first_in = next((x for x in punches if x.punch_type == 'in'), None)
    last_out = next((x for x in reversed(punches) if x.punch_type == 'out'), None)
    total_hours = None
    status = 'Present'

    if first_in and last_out:
        delta = last_out.timestamp - first_in.timestamp
        total_hours = round(delta.total_seconds() / 3600, 2)

    ad = AttendanceDay.query.filter_by(employee_id=user.employee.id, date=p_date).first()
    if not ad:
        ad = AttendanceDay(
            employee_id=user.employee.id,
            date=p_date,
            total_work_hours=total_hours or 0,
            status=status
        )
        db.session.add(ad)
    else:
        ad.total_work_hours = total_hours or ad.total_work_hours

    db.session.commit()

    record_audit(user.id, f'Punch {punch_type} at {timestamp.isoformat()}', 'Attendance')

    return jsonify({
        'msg': 'punched',
        'punch': {
            'id': p.id,
            'punch_type': p.punch_type,
            'timestamp': p.timestamp.isoformat()
        }
    }), 201


@app.route('/api/attendance/my', methods=['GET'])
@jwt_required()
def attendance_my():
    user = User.query.get(get_jwt_identity())
    if not user or not user.employee:
        return jsonify({'msg': 'employee record required'}), 400
    emp_id = user.employee.id
    punches = AttendancePunch.query.filter_by(employee_id=emp_id).order_by(AttendancePunch.timestamp.desc()).limit(100).all()
    days = AttendanceDay.query.filter_by(employee_id=emp_id).order_by(AttendanceDay.date.desc()).limit(100).all()
    return jsonify({
        'punches': [{'id': p.id, 'type': p.punch_type, 'ts': p.timestamp.isoformat()} for p in punches],
        'days': [{'id': d.id, 'date': d.date.isoformat(), 'hours': float(d.total_work_hours or 0), 'status': d.status} for d in days]
    })

@app.route('/api/attendance', methods=['GET'])
@role_required(['admin', 'hr', 'manager'])
def attendance_all():
    # filter by date range optional
    start = request.args.get('start')
    end = request.args.get('end')
    q = AttendanceDay.query
    if start:
        q = q.filter(AttendanceDay.date >= datetime.fromisoformat(start).date())
    if end:
        q = q.filter(AttendanceDay.date <= datetime.fromisoformat(end).date())
    days = q.order_by(AttendanceDay.date.desc()).limit(100).all()
    return jsonify([{'id': d.id, 'employee_id': d.employee_id, 'date': d.date.isoformat(), 'hours': float(d.total_work_hours or 0), 'status': d.status} for d in days])

# --- Leaves
@app.route('/api/leaves', methods=['POST'])
@jwt_required()
def leaves_create():
    data = request.get_json() or {}
    user = User.query.get(get_jwt_identity())
    if not user or not user.employee:
        return jsonify({'msg': 'employee record required'}), 400
    lt_id = data.get('leave_type_id')
    start_date = datetime.fromisoformat(data.get('start_date')).date() if data.get('start_date') else None
    end_date = datetime.fromisoformat(data.get('end_date')).date() if data.get('end_date') else None
    leave = Leave(employee_id=user.employee.id, leave_type_id=lt_id, start_date=start_date, end_date=end_date, status='Pending')
    db.session.add(leave)
    db.session.commit()
    record_audit(user.id, f'Created leave {leave.id}', 'Leave')
    return jsonify({'msg': 'leave requested', 'leave': {'id': leave.id}}), 201

@app.route('/api/leaves/my', methods=['GET'])
@jwt_required()
def leaves_my():
    user = User.query.get(get_jwt_identity())
    leaves = Leave.query.filter_by(employee_id=user.employee.id).order_by(Leave.start_date.desc()).all()
    res = []
    for l in leaves:
        res.append({'id': l.id, 'leave_type_id': l.leave_type_id, 'start': l.start_date.isoformat() if l.start_date else None, 'end': l.end_date.isoformat() if l.end_date else None, 'status': l.status, 'approved_by': l.approved_by})
    return jsonify(res)

@app.route('/api/leaves/pending', methods=['GET'])
@role_required(['hr', 'manager', 'admin'])
def leaves_pending():
    leaves = Leave.query.filter_by(status='Pending').order_by(Leave.start_date.desc()).all()
    return jsonify([{'id': l.id, 'employee_id': l.employee_id, 'start': l.start_date.isoformat() if l.start_date else None, 'end': l.end_date.isoformat() if l.end_date else None} for l in leaves])

@app.route('/api/leaves/<int:leave_id>/approve', methods=['POST'])
@role_required(['manager', 'hr', 'admin'])
def leaves_approve(leave_id):
    data = request.get_json() or {}
    action = data.get('action')  # 'approve' or 'reject'
    if action not in ('approve', 'reject'):
        return jsonify({'msg': 'action must be approve or reject'}), 400
    leave = Leave.query.get(leave_id)
    if not leave:
        return jsonify({'msg': 'leave not found'}), 404
    approver_user = User.query.get(get_jwt_identity())
    approver_emp = approver_user.employee
    leave.status = 'Approved' if action == 'approve' else 'Rejected'
    leave.approved_by = approver_emp.id if approver_emp else None
    db.session.commit()
    record_audit(approver_user.id, f'{action}ed leave {leave_id}', 'Leave')
    return jsonify({'msg': f'leave {leave.status}'})

# --- Payroll
@app.route('/api/payruns', methods=['POST'])
@role_required(['finance', 'admin', 'hr'])
def payruns_create():
    data = request.get_json() or {}
    month = data.get('month')
    if not month:
        return jsonify({'msg': 'month required YYYY-MM'}), 400
    pr = Payrun(month=month, status='Draft', totals=Decimal('0'))
    db.session.add(pr)
    db.session.commit()
    record_audit(get_jwt_identity(), f'Created payrun {pr.id} for {month}', 'Payrun')
    return jsonify({'id': pr.id, 'month': pr.month}), 201

@app.route('/api/payruns/<int:payrun_id>/process', methods=['POST'])
@role_required(['finance', 'admin'])
def payruns_process(payrun_id):
    pr = Payrun.query.get(payrun_id)
    if not pr:
        return jsonify({'msg': 'payrun not found'}), 404
    # naive payslip generation: sum BASIC + components for all active employees
    employees = Employee.query.filter(Employee.status == 'active').all()
    totals = Decimal('0')
    for emp in employees:
        # collect latest salary components
        comps = db.session.query(EmployeeSalary, SalaryComponent).join(SalaryComponent, EmployeeSalary.component_id == SalaryComponent.id).filter(EmployeeSalary.employee_id == emp.id).all()
        details = {}
        net = Decimal('0')
        for es, sc in comps:
            amt = es.amount or Decimal('0')
            details[sc.code] = float(amt)
            if sc.type == 'earning':
                net += amt
            else:
                net -= amt
        payslip = Payslip(payrun_id=pr.id, employee_id=emp.id, details=details, net_pay=net)
        db.session.add(payslip)
        totals += net
    pr.status = 'Processed'
    pr.totals = totals
    db.session.commit()
    record_audit(get_jwt_identity(), f'Processed payrun {pr.id}', 'Payrun')
    return jsonify({'msg': 'processed', 'payrun_id': pr.id, 'totals': float(totals)})

@app.route('/api/payslips/<int:payslip_id>', methods=['GET'])
@jwt_required()
def payslip_get(payslip_id):
    p = Payslip.query.get(payslip_id)
    if not p:
        return jsonify({'msg': 'not found'}), 404
    # restrict: employee can only access their own payslip unless admin/finance
    user = User.query.get(get_jwt_identity())
    if user.role not in ('admin', 'finance') and (not user.employee or user.employee.id != p.employee_id):
        return jsonify({'msg': 'forbidden'}), 403
    return jsonify({'id': p.id, 'payrun_id': p.payrun_id, 'employee_id': p.employee_id, 'details': p.details, 'net_pay': float(p.net_pay)})

# --- Reports
@app.route('/api/reports/attendance', methods=['GET'])
@role_required(['admin', 'hr', 'manager'])
def report_attendance():
    # example: count present days in range
    start = request.args.get('start')
    end = request.args.get('end')
    q = db.session.query(AttendanceDay.status, db.func.count(AttendanceDay.id)).group_by(AttendanceDay.status)
    if start:
        q = q.filter(AttendanceDay.date >= datetime.fromisoformat(start).date())
    if end:
        q = q.filter(AttendanceDay.date <= datetime.fromisoformat(end).date())
    rows = q.all()
    return jsonify({r[0]: int(r[1]) for r in rows})

@app.route('/api/reports/leave', methods=['GET'])
@role_required(['admin', 'hr'])
def report_leave():
    q = db.session.query(LeaveType.name, db.func.count(Leave.id)).join(LeaveType, Leave.leave_type_id == LeaveType.id).group_by(LeaveType.name)
    rows = q.all()
    return jsonify({r[0]: int(r[1]) for r in rows})

@app.route('/api/reports/payroll', methods=['GET'])
@role_required(['admin', 'finance'])
def report_payroll():
    q = db.session.query(Payrun.month, db.func.sum(Payrun.totals)).group_by(Payrun.month).order_by(Payrun.month.desc())
    rows = q.all()
    return jsonify([{ 'month': r[0], 'total': float(r[1] or 0) } for r in rows])

# --- Settings
@app.route('/api/settings/company', methods=['GET', 'POST'])
@role_required(['admin'])
def settings_company():
    if request.method == 'GET':
        items = CompanySetting.query.all()
        return jsonify({i.key: i.value for i in items})
    data = request.get_json() or {}
    # upsert keys
    for k, v in data.items():
        cs = CompanySetting.query.filter_by(key=k).first()
        if cs:
            cs.value = v
        else:
            cs = CompanySetting(key=k, value=v)
            db.session.add(cs)
    db.session.commit()
    record_audit(get_jwt_identity(), 'Updated company settings', 'Settings')
    return jsonify({'msg': 'saved'})

@app.route('/api/settings/salary-components', methods=['GET', 'POST'])
@role_required(['admin', 'finance'])
def settings_salary_components():
    if request.method == 'GET':
        comps = SalaryComponent.query.all()
        return jsonify([{'id': c.id, 'code': c.code, 'name': c.name, 'type': c.type, 'calc_formula': c.calc_formula} for c in comps])
    data = request.get_json() or {}
    # expect list of components
    for item in data.get('components', []):
        if 'id' in item:
            c = SalaryComponent.query.get(item['id'])
            if not c: continue
            c.code = item.get('code', c.code)
            c.name = item.get('name', c.name)
            c.type = item.get('type', c.type)
            c.calc_formula = item.get('calc_formula', c.calc_formula)
        else:
            c = SalaryComponent(code=item['code'], name=item.get('name'), type=item.get('type'), calc_formula=item.get('calc_formula'))
            db.session.add(c)
    db.session.commit()
    record_audit(get_jwt_identity(), 'Updated salary components', 'Settings')
    return jsonify({'msg': 'ok'})

@app.route('/api/settings/users', methods=['GET'])
@role_required(['admin'])
def settings_users():
    users = User.query.all()
    return jsonify([u.to_dict() for u in users])

# --- Audit
@app.route('/api/audit/log', methods=['GET'])
@role_required(['admin'])
def audit_logs():
    q = AuditLog.query.order_by(AuditLog.created_at.desc()).limit(200)
    logs = q.all()
    return jsonify([
        {
            'id': l.id,
            'user_id': l.user_id,
            'action': l.action,
            'object_type': l.object_type,
            'created_at': l.created_at.isoformat()
        } for l in logs
    ])


# --- Bootstrap sample data loader (safe to run once) ---
# --- Bootstrap sample data loader (safe to run once) ---
@app.cli.command('initdb')
def initdb():
    """Create tables and insert sample required records."""
    db.create_all()
    # insert basic roles/permissions if missing
    if not Role.query.first():
        roles = ['admin', 'hr', 'manager', 'employee', 'finance']
        for r in roles:
            db.session.add(Role(name=r))
    if not Permission.query.first():
        perms = ['manage_users', 'view_payroll', 'approve_leaves', 'edit_attendance', 'generate_reports']
        for p in perms:
            db.session.add(Permission(name=p))
    # company settings default
    if not CompanySetting.query.filter_by(key='company_name').first():
        db.session.add(CompanySetting(key='company_name', value='WorkZen Pvt Ltd'))
        db.session.add(CompanySetting(key='currency', value='INR'))
        db.session.add(CompanySetting(key='timezone', value='Asia/Kolkata'))
        db.session.add(CompanySetting(key='work_hours_per_day', value='8'))
    db.session.commit()
    print('Initialized DB')



@app.errorhandler(404)
def not_found(e):
    return jsonify({'msg': 'Not found'}), 404


@app.errorhandler(400)
def bad_request(e):
    return jsonify({'msg': 'Bad request'}), 400



# --- Run ---
if __name__ == '__main__':
    # create tables if run directly (for quick testing)
    with app.app_context():
        db.create_all()
    app.run(host='0.0.0.0', port=5000, debug=True)
