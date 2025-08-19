from flask import Flask, render_template, request, redirect, url_for, flash
from flask_sqlalchemy import SQLAlchemy
from flask_login import (
    LoginManager, login_user, logout_user, login_required,
    current_user, UserMixin
)
from werkzeug.security import generate_password_hash, check_password_hash
from flask_cors import CORS
from datetime import datetime
import enum

app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secure-key'
app.config['SQLALCHEMY_DATABASE_URI'] = 'sqlite:///passport_app.db'
app.config['SQLALCHEMY_TRACK_MODIFICATIONS'] = False

db = SQLAlchemy(app)
login_manager = LoginManager(app)
login_manager.login_view = "login"
CORS(app, supports_credentials=True, origins=["http://localhost:8000", "http://127.0.0.1:8000"])

class RoleEnum(enum.Enum):
    ADMIN = 'admin'
    APPLICANT = 'applicant'
    VENDOR = 'vendor'

class User(db.Model, UserMixin):
    id = db.Column(db.Integer, primary_key=True)
    username = db.Column(db.String(80), unique=True, nullable=False)
    email = db.Column(db.String(120), unique=True, nullable=False)
    password_hash = db.Column(db.String(128))
    role = db.Column(db.String(20), nullable=False)
    cnic = db.Column(db.String(20), nullable=True)
    nicop = db.Column(db.String(20), nullable=True)
    crc = db.Column(db.String(20), nullable=True)

    @property
    def password(self):
        raise AttributeError("Password is write-only")

    @password.setter
    def password(self, password):
        self.password_hash = generate_password_hash(password)

    def verify_password(self, password):
        return check_password_hash(self.password_hash, password)

class PassportApplication(db.Model):
    id = db.Column(db.Integer, primary_key=True)
    applicant_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=False)
    submitted_by_id = db.Column(db.Integer, db.ForeignKey('user.id'), nullable=True)
    service_type = db.Column(db.String(100), nullable=False)
    status = db.Column(db.String(20), default='Pending')  # Pending, Approved, Rejected
    created_at = db.Column(db.DateTime, default=datetime.utcnow)
    updated_at = db.Column(db.DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)

    applicant = db.relationship('User', foreign_keys=[applicant_id], backref='applications_made')
    submitted_by = db.relationship('User', foreign_keys=[submitted_by_id], backref='applications_processed')

@login_manager.user_loader
def load_user(user_id):
    return User.query.get(int(user_id))

@app.route('/')
def home():
    if current_user.is_authenticated:
        if current_user.role == RoleEnum.ADMIN.value:
            return redirect(url_for('dashboard_admin'))
        elif current_user.role == RoleEnum.APPLICANT.value:
            return redirect(url_for('dashboard_applicant'))
        elif current_user.role == RoleEnum.VENDOR.value:
            return redirect(url_for('dashboard_vendor'))
    return redirect(url_for('login'))

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        user = User.query.filter_by(username=request.form['username']).first()
        if user and user.verify_password(request.form['password']):
            login_user(user)
            flash("Logged in successfully.")
            return redirect(url_for('home'))
        flash("Invalid username or password.")
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        email = request.form['email']
        password = request.form['password']
        role = request.form['role']
        cnic = request.form.get('cnic')
        nicop = request.form.get('nicop')
        crc = request.form.get('crc')

        if User.query.filter((User.username==username) | (User.email==email)).first():
            flash('Username or Email already exists.')
            return redirect(url_for('register'))

        if role == RoleEnum.APPLICANT.value and not (cnic or nicop or crc):
            flash('Applicants must provide CNIC, NICOP or CRC.')
            return redirect(url_for('register'))

        if cnic and User.query.filter_by(cnic=cnic).first():
            flash('CNIC already registered.')
            return redirect(url_for('register'))
        if nicop and User.query.filter_by(nicop=nicop).first():
            flash('NICOP already registered.')
            return redirect(url_for('register'))
        if crc and User.query.filter_by(crc=crc).first():
            flash('CRC already registered.')
            return redirect(url_for('register'))

        user = User(username=username, email=email, role=role, cnic=cnic, nicop=nicop, crc=crc)
        user.password = password
        db.session.add(user)
        db.session.commit()
        flash('Registered successfully. Please login.')
        return redirect(url_for('login'))
    return render_template('register.html')

@app.route('/logout')
@login_required
def logout():
    logout_user()
    flash('You have been logged out.')
    return redirect(url_for('login'))

# Admin dashboard shows all users and passport applications with approve/reject

@app.route('/dashboard/admin', methods=['GET', 'POST'])
@login_required
def dashboard_admin():
    if current_user.role != RoleEnum.ADMIN.value:
        flash('Access denied.')
        return redirect(url_for('login'))

    if request.method == 'POST':
        # Approve or reject application
        app_id = request.form.get('application_id')
        action = request.form.get('action')
        application = PassportApplication.query.get(app_id)
        if application:
            if action == 'approve':
                application.status = 'Approved'
            elif action == 'reject':
                application.status = 'Rejected'
            db.session.commit()
            flash(f"Application {action}d.")
        else:
            flash("Application not found.")

    users = User.query.all()
    applications = PassportApplication.query.order_by(PassportApplication.created_at.desc()).all()
    return render_template('dashboard_admin.html', users=users, applications=applications)

# Applicants can submit new applications and view their own applications

@app.route('/dashboard/applicant', methods=['GET', 'POST'])
@login_required
def dashboard_applicant():
    if current_user.role != RoleEnum.APPLICANT.value:
        flash('Access denied.')
        return redirect(url_for('login'))

    if request.method == 'POST':
        service_type = request.form.get('service_type')
        if not service_type:
            flash('Please select a service type.')
        else:
            new_app = PassportApplication(applicant_id=current_user.id, service_type=service_type)
            db.session.add(new_app)
            db.session.commit()
            flash('Passport application submitted.')

    my_applications = PassportApplication.query.filter_by(applicant_id=current_user.id).order_by(PassportApplication.created_at.desc()).all()
    return render_template('dashboard_applicant.html', applications=my_applications)

# Vendor can view all applications and assign themselves to them (submit)

@app.route('/dashboard/vendor', methods=['GET', 'POST'])
@login_required
def dashboard_vendor():
    if current_user.role != RoleEnum.VENDOR.value:
        flash('Access denied.')
        return redirect(url_for('login'))

    if request.method == 'POST':
        app_id = request.form.get('application_id')
        action = request.form.get('action')
        application = PassportApplication.query.get(app_id)
        if application:
            if action == 'assign':
                application.submitted_by_id = current_user.id
                db.session.commit()
                flash('Application assigned to you.')
        else:
            flash('Application not found.')

    unassigned_apps = PassportApplication.query.filter_by(submitted_by_id=None).order_by(PassportApplication.created_at.desc()).all()
    assigned_apps = PassportApplication.query.filter_by(submitted_by_id=current_user.id).order_by(PassportApplication.created_at.desc()).all()
    return render_template('dashboard_vendor.html', unassigned_apps=unassigned_apps, assigned_apps=assigned_apps)

if __name__ == "__main__":
    with app.app_context():
        db.create_all()
    app.run(debug=True)
