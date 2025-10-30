from flask import Flask,render_template,request,redirect,session,jsonify,flash
import mysql.connector
import random
import calendar
import os
from datetime import date
from werkzeug.security import generate_password_hash,check_password_hash
from datetime import datetime,timedelta
from flask_mail import Mail,Message
from werkzeug.utils import secure_filename

app = Flask(__name__)
app.config['UPLOAD_FOLDER'] = '/static/uploads'
app.secret_key = 'weffhjisagh'

app.config['MAIL_SERVER'] = 'smtp.gmail.com'
app.config['MAIL_PORT'] = 587
app.config['MAIL_USE_TLS'] = True
app.config['MAIL_USERNAME'] = 'hetvisuthar311@gmail.com'
app.config['MAIL_PASSWORD'] = 'izcy kjlq umdt lqze'

mail = Mail(app)

def get_db_connection():
    return mysql.connector.connect(
        host = "localhost",
        user = "root",
        password = "",
        database = "doctorbooking"
    )

def send_otp_via_email(email,otp):
    try:
        msg = Message("Your OTP is: ",sender=app.config['MAIL_USERNAME'],recipients=[email])
        msg.body = f"Your OTP is: {otp}"
        mail.send(msg)
        return True
    except Exception as e:
        print("Mail Error",e)
        return False
    
@app.route('/admin/admin_login',methods = ['GET','POST'])
def admin_login():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email','').strip()
        password = data.get('password','').strip()

        con = get_db_connection()
        cursor = con.cursor(dictionary=True)
        cursor.execute("SELECT * FROM admins WHERE email = %s",(email,))
        admin = cursor.fetchone()
        con.close()

        if admin and check_password_hash(admin['password'],password):
            otp = str(random.randint(100000,999999))
            session['admin_id'] = admin['id']
            session['admin_email'] = email
            session['admin_otp'] = otp
            session['admin_otp_time'] = datetime.now().timestamp()

            if send_otp_via_email(email,otp):
                return jsonify(success = True,message = "OTP Sent to your email",redirect = "/admin/admin_verify_otp")
            else:
                return jsonify(success = False,message = "Failed to send OTP. Try again.")
            
        else:
            return jsonify(success = False,message = "Invalid email or password.")
    return render_template("admin/admin_login.html")     

@app.route('/admin/admin_verify_otp',methods = ['GET','POST'])
def admin_verify_otp():
    if request.method == 'POST':
        data = request.get_json()
        entered_otp = data.get('otp','').strip()
        correct_otp = session.get('admin_otp')
        otp_time_ts = session.get('admin_otp_time')

        if not correct_otp or not otp_time_ts:
            return jsonify(success = False,message = "OTP expired or not found.Please login again.")
        
        otp_time = datetime.fromtimestamp((otp_time_ts))
        if datetime.now() - otp_time > timedelta(minutes=5):
            session.pop('admin_otp',None)
            session.pop('admin_otp_time',None)
            return jsonify(success = False , message = "OTP expired! Please login again.")
        
        if entered_otp == correct_otp:
            session.pop('admin_otp',None)
            session.pop('admin_otp_time',None)
            session['admin_logged_in'] = True
            return jsonify(success = True , message = "OTP Verified!",redirect = "/admin/admin_dashboard")
        
        else:
            return jsonify(success = False , message = "Incorrect OTP. Try again.")
    return render_template("admin/admin_verify_otp.html")    

@app.route('/admin/admin_forgot_password',methods = ['GET','POST'])
def admin_forgot_password():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email','').strip()
        con = get_db_connection()
        cursor = con.cursor(dictionary=True)
        cursor.execute("SELECT * FROM admins WHERE email = %s",(email,))
        admin = cursor.fetchone()
        con.close()

        if not admin:
            return jsonify(success = False , message = "Email not registered!")
        
        otp = str(random.randint(100000,999999))
        session['admin_reset_email'] = email
        session['admin_reset_otp'] = otp
        session['admin_reset_otp_time'] = datetime.now().timestamp()

        if send_otp_via_email(email,otp):
            return jsonify(success = True , message = "OTP Sent to your email!",redirect = "/admin/admin_verify_reset_otp")
        else:
            return jsonify(success = False , message = "Failed to send OTP. Please try again.")
    return render_template("admin/admin_forgot_password.html")    

@app.route('/admin/admin_verify_reset_otp', methods = ['GET','POST'])
def admin_verify_reset_otp():
    if request.method == 'POST':
        data = request.get_json()
        entered_otp = data.get('otp','').strip()
        correct_otp = session.get('admin_reset_otp')
        otp_time_ts = session.get('admin_reset_otp_time')

        if not correct_otp or not otp_time_ts:
            return jsonify(success = False , message = "OTP expired or not found. Please try again.")
        
        otp_time = datetime.fromtimestamp(otp_time_ts)
        if datetime.now() - otp_time > timedelta(minutes=5):
            session.pop('admin_reset_otp',None)
            session.pop('admin_reset_otp_time',None)
            return jsonify(success = False , message = "OTP Expired. Please request again.")
        
        if entered_otp == correct_otp:
            session.pop('admin_reset_otp',None)
            session.pop('admin_reset_otp_time',None)
            session['admin_reset_otp_verified'] = True
            return jsonify(success = True , message = "OTP Verified!", redirect = "/admin/admin_reset_password")
        else:
            return jsonify(success = False , message = "Incorrect OTP.")
    return render_template("admin/admin_verify_reset_otp.html")  

@app.route('/admin/admin_reset_password' , methods = ['GET','POST'])
def admin_reset_password():
    if request.method == 'POST':
        if not session.get('admin_reset_otp_verified'):
            return jsonify(success = False , message = "Unauthoried Access")
        data = request.get_json()
        new_password = data.get('new_password','').strip()
        confirm_password = data.get('confirm_password','').strip()

        if new_password != confirm_password:
            return jsonify(success = False , message = "Password do not match!")
        
        hashed = generate_password_hash(new_password)
        email = session.get('admin_reset_email')
        con = get_db_connection()
        cursor = con.cursor(dictionary=True)
        cursor.execute("UPDATE admins SET password = %s WHERE email = %s",(hashed,email))
        con.commit()
        con.close()

        session.pop('admin_reset_email',None)
        session.pop('admin_reset_otp_verified',None)
        return jsonify(success = True , message = "Password reset successfully!", redirect = "/admin/admin_login")
    
    return render_template("admin/admin_reset_password.html")
    
@app.route('/admin/admin_logout')
def admin_logout():
    session.clear()
    flash("Logout Successfully! Please login")
    return redirect('/admin/admin_login')

@app.route('/admin/admin_dashboard')
def admin_dashboard():
    if not session.get('admin_logged_in'):
        flash("Please login to continue", "warning")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor()

    #total doctors
    cursor.execute("SELECT COUNT(*) FROM doctors")
    total_doctors = cursor.fetchone()[0]

    #total patients
    cursor.execute("SELECT COUNT(*) FROM users")
    total_patients = cursor.fetchone()[0]

    #total attended appointment
    cursor.execute("SELECT COUNT(*) FROM appointment WHERE status = 'approved'")
    total_attend = cursor.fetchone()[0]

    #total pending appointment
    cursor.execute("SELECT COUNT(*) FROM appointment WHERE status = 'pending'")
    total_pending = cursor.fetchone()[0]

    cursor.execute("SELECT DATE_FORMAT(appointment_date,'%b')AS month,COUNT(*) FROM appointment WHERE appointment_date >= DATE_SUB(CURDATE(), INTERVAL 3 MONTH) GROUP BY month ORDER BY MIN(appointment_date)")
    monthly = cursor.fetchall()
    months = [row[0] for row in monthly]
    patient_counts = [row[1] for row in monthly]

    cursor.execute("""
    SELECT a.appointment_id, p.name, d.name, a.appointment_date, a.appointment_time, a.status
    FROM appointment a
    JOIN users p ON a.user_id = p.user_id
    JOIN doctors d ON a.doctor_id = d.doctor_id
    WHERE a.status = 'pending' OR a.status = 'approved'
    ORDER BY a.appointment_date DESC
    LIMIT 5
""")
    appointments = cursor.fetchall()
    print(appointments) 

    #fetch doctor
    cursor.execute("SELECT DISTINCT doctor_id,name,specialization FROM doctors")
    doctors = cursor.fetchall()

    #fetch patients
    cursor.execute("SELECT user_id,name,email,phone,is_blocked FROM users ORDER BY user_id DESC LIMIT 5")
    patients = cursor.fetchall()

    con.close()
    return render_template("admin/admin_dashboard.html",total_doctors=total_doctors,
                           total_patients=total_patients,total_attend=total_attend,total_pending=total_pending,
                           months=months , patient_counts=patient_counts,appointments=appointments,doctors=doctors,patients=patients)

@app.route('/admin/admin_add_doctor',methods = ['GET','POST'])
def admin_add_doctor():
    if not session.get('admin_logged_in'):
        flash("Please login to continue.","warning")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    
    if request.method == 'GET':
        cursor.execute("SELECT department_id,name FROM department WHERE status = 1")
        departments = cursor.fetchall()
        con.close()
        return render_template("admin/admin_add_doctor.html",departments = departments)
    
    data = request.get_json()

    fields = ['department_id','name','email','password','phone','gender','qualification','specialization','experience','address','city']
    values = {}

    for field in fields:
        values[field] = data.get(field,'').strip()

    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT * FROM doctors WHERE email = %s",(values['email'],))
    existing = cursor.fetchone()

    if existing:
        con.close()
        return jsonify(success = False , message = "Doctor already exist with this email!")
    
    hashed_password = generate_password_hash(values['password'])

    cursor.execute("INSERT INTO `doctors`(`department_id`,`name`, `email`, `password`, `phone`, `gender`, `qualification`, `specialization`, `experience`, `address`, `city`) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)",
                   (values['department_id'],values['name'], values['email'],hashed_password , values['phone'],
                   values['gender'],values['qualification'],values['specialization'],values['experience'],values['address'],values['city']))
    
    con.commit()
    con.close()
    return jsonify(success = True , message = "Doctor Added Successfully!")

@app.route('/admin/admin_view_doctor')
def admin_view_doctor():
    if not session.get('admin_logged_in'):
        flash("Please login to continue.","warning")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT d.*,dept.name AS department_name FROM doctors d LEFT JOIN department dept ON d.department_id = dept.department_id")
    doctors = cursor.fetchall()
    con.close()
    return render_template("admin/admin_view_doctor.html", doctors = doctors)

@app.route('/admin/admin_edit_doctor/<int:doctor_id>', methods = ['GET'])
def admin_edit_doctor(doctor_id):
    if not session.get('admin_logged_in'):
        flash("Please login to continue.","warning")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT * FROM doctors WHERE doctor_id = %s",(doctor_id,))
    doctor = cursor.fetchone()
    cursor.execute("SELECT department_id,name FROM department WHERE status = 1")
    departments = cursor.fetchall()
    con.close()

    if not doctor:
        flash("Doctor not found!","danger")
        return redirect('/admin/admin_view_doctor')

    return render_template("admin/admin_edit_doctor.html",doctor = doctor,departments = departments)

@app.route('/admin/admin_update_doctor/<int:doctor_id>',methods = ['POST'])
def admin_update_doctor(doctor_id):
    if not session.get('admin_logged_in'):
        return jsonify(success = False, message = "Unauthorized access!")
    
    data = request.get_json()
    fields = ['department_id','name','email','phone','gender','qualification','specialization','experience','address','city']
    values = [data.get(field , '').strip() for field in fields]

    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("UPDATE `doctors` SET `department_id` = %s,`name`= %s,`email`= %s ,`phone`= %s ,`gender`= %s ,`qualification`= %s,`specialization`= %s,`experience`= %s ,`address`= %s,`city`= %s WHERE doctor_id = %s",(*values,doctor_id))
    con.commit()
    con.close()
    return jsonify(success = True , message = "Doctor updated successfully!", redirect = "/admin/admin_view_doctor")

@app.route('/admin/admin_delete_doctor/<int:doctor_id>')
def admin_delete_doctor(doctor_id):
    if not session.get('admin_logged_in'):
        return jsonify(success = False , message = "Unauthorized access!")
    
    con = get_db_connection()
    cursor = con.cursor()
    
    cursor.execute("DELETE FROM doctors WHERE doctor_id = %s",(doctor_id,))
    con.commit()
    con.close()
    flash("Doctor deleted successfully!","success")

    return redirect('/admin/admin_view_doctor')

@app.route('/admin/admin_view_user',methods = ['GET','POST'])
def admin_view_user():
    if not session.get('admin_logged_in'):
        flash("Please login first.")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)

    if request.method == 'POST':
        data = request.get_json()
        user_id = data.get('user_id')
        action = data.get('action')
        status = 1 if action == 'block' else 0

        cursor.execute("UPDATE users SET is_blocked = %s WHERE user_id = %s",(status,user_id))
        con.commit()
        con.close()
        return jsonify(success = True , message = f"User {'blocked' if status else 'unblocked'}successfully.")
    
    cursor.execute("SELECT user_id , name , email , phone , is_blocked FROM users")
    users = cursor.fetchall()
    con.close()
    return render_template("admin/admin_view_user.html",users = users)

@app.route('/admin/admin_view_appointment')
def admin_view_appointment():
    if not session.get('admin_logged_in'):
        flash("Please login to continue.")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)

    cursor.execute("""SELECT a.appointment_id ,
                   u.name AS patient_name, d.name AS doctor_name,
                   a.appointment_date , a.appointment_time, a.status
                   FROM appointment a JOIN users u ON a.user_id = u.user_id
                   JOIN doctors d ON a.doctor_id = d.doctor_id
                   ORDER BY a.appointment_date DESC , a.appointment_time DESC""")
    appointments = cursor.fetchall()
    con.close()
    return render_template("admin/admin_view_appointment.html",appointments = appointments)

@app.route('/admin/admin_add_department',methods = ['POST','GET'])
def admin_add_department():
    if not session.get('admin_logged_in'):
        flash("Please login to continue.")
        return redirect('/admin/admin_login')

    if request.method == 'GET':
        return render_template("admin/admin_add_department.html")
    
    name = request.form.get('name').strip()
    description = request.form.get('description').strip()
    image = request.files.get('image')

    if not name or not description or not image:
        return jsonify(success = False , message = "All fields are required!")
    
    image_filename = secure_filename(image.filename)

    upload_folder = os.path.join(os.getcwd(), 'static/uploads')
    if not os.path.exists(upload_folder):
        os.makedirs(upload_folder)

    image_path = os.path.join(upload_folder, image_filename)
    image.save(image_path)

    con = get_db_connection()
    cursor = con.cursor()
    cursor.execute("INSERT INTO department (name, description, image, status) VALUES (%s, %s, %s, %s)",
                   (name, description, image_filename, 1))
    con.commit()
    cursor.close()
    con.close()
    return jsonify(success=True, message="Department added successfully!")    

@app.route('/admin/admin_view_department')
def admin_view_department():
    if not session.get('admin_logged_in'):
        flash("Please login to continue.")
        return redirect('/admin/admin_login')
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT * FROM `department`")
    departments = cursor.fetchall()
    con.close()
    return render_template("admin/admin_view_department.html",departments = departments)


@app.route('/admin/admin_edit_department/<int:department_id>',methods = ['GET'])
def admin_edit_department(department_id):
    if not session.get('admin_logged_in'):
        flash("Please login to continue.")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT * FROM department WHERE department_id = %s",(department_id,))
    department = cursor.fetchone()
    con.close()
    
    if not department:
        flash("Department not found!")
        return redirect('/admin/admin_view_department')
    return render_template("admin/admin_edit_department.html",department = department)

@app.route('/admin/admin_update_department/<int:department_id>' , methods = ['POST'])
def admin_update_department(department_id):
    if not session.get('admin_logged_in'):
        flash("Please login to continue.")
        return redirect('/admin/admin_login')
    
    name = request.form.get('name').strip()
    description = request.form.get('description').strip()
    image = request.files.get('image')

    con = get_db_connection()
    cursor = con.cursor()

    if image and image.filename != '':
        image_filename = secure_filename(image.filename)
        upload_folder = os.path.join(os.getcwd(), 'static/uploads')
        if not os.path.exists(upload_folder):
            os.makedirs(upload_folder)
        image_path = os.path.join(upload_folder,image_filename)
        image.save(image_path)

        cursor.execute("""UPDATE department SET name = %s,description = %s,image = %s WHERE department_id = %s""",
                       (name,description,image_filename,department_id))
    else:
        cursor.execute("""UPDATE department SET name = %s,description = %s WHERE department_id = %s""",
                       (name,description,department_id))

    con.commit()
    cursor.close()
    con.close()
    return jsonify(success=True , message = "Department updated successfully!", redirect = '/admin/admin_view_department')  

@app.route('/admin/admin_delete_department/<int:department_id>')
def admin_delete_department(department_id):
    if not session.get('admin_logged_in'):
        flash("Please login to continue.")
        return redirect('/admin/admin_login')
    
    con = get_db_connection()
    cursor = con.cursor()
    cursor.execute("DELETE FROM department WHERE department_id = %s",(department_id,))
    con.commit()
    con.close()
     
    flash("Department deleted successfully!", "success")
    return redirect('/admin/admin_view_department')  

@app.route('/admin/admin_today_schedule')
def admin_today_schedule():
    if not session.get('admin_logged_in'):
        flash("Please login to continue.")
        return redirect('/admin/admin_login')
    
    today_day = datetime.now().strftime('%A')
    con = get_db_connection()
    
    

@app.route('/doctor/doctor_login',methods = ['GET','POST'])
def doctor_login():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email','').strip()
        password = data.get('password','').strip()

        con = get_db_connection()
        cursor = con.cursor(dictionary=True)
        cursor.execute("SELECT * FROM doctors WHERE email = %s",(email,))
        doctor = cursor.fetchone()
        con.close()

        if doctor and check_password_hash(doctor['password'],password):
            session['doctor_id'] = doctor['doctor_id']
            session['doctor_name'] = doctor['name']
            session['doctor_logged_in'] = True
            return jsonify(success = True , message = "Login Successful!",redirect = "/doctor/doctor_dashboard")
        else:
            return jsonify(success = False , message = "Invalid email or password!")
    return render_template("doctor/doctor_login.html")  

@app.route('/doctor/doctor_logout')
def doctor_logout():
    session.clear()
    flash("Logout successful!")
    return redirect('/doctor/doctor_login')

@app.route('/doctor/doctor_view_appointment' , methods = ['GET','POST'])
def doctor_view_appointment():
    if not session.get('doctor_logged_in'):
        flash("Please login to continue.")
        return redirect('/doctor/doctor_login')
    
    doctor_id = session.get('doctor_id')

    con = get_db_connection()
    cursor = con.cursor(dictionary=True)

    if request.method == 'POST':
        data = request.get_json()
        appointment_id = data.get('appointment_id')
        status = data.get('status').lower()

        if status not in ['approved' , 'rejected']:
            return jsonify(success = False , message = "Invalid Status")
        
        cursor.execute("UPDATE appointment SET status = %s WHERE appointment_id = %s AND doctor_id = %s",(status,appointment_id,doctor_id))
        con.commit()
        con.close()
        return jsonify(success = True , message = f"Appointment {status} successfully.")
    
    cursor.execute("""SELECT a.appointment_id , u.name AS patient_name ,
                   a.appointment_date , a.appointment_time , a.status FROM appointment a JOIN users u ON a.user_id = u.user_id
                   WHERE a.doctor_id = %s ORDER BY a.appointment_date DESC ,  a.appointment_time DESC""",(doctor_id,))
    appointments = cursor.fetchall()
    con.close()
    return render_template("doctor/doctor_view_appointment.html",appointments = appointments)

@app.route('/doctor/doctor_profile' , methods = ['GET','POST'])
def doctor_profile():
    if not session.get('doctor_logged_in'):
        flash("Please login to continue.")
        return redirect('/doctor/doctor_login')
    
    doctor_id = session.get('doctor_id')
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)

    if request.method == 'POST':
        data = request.get_json()
        cursor.execute("""UPDATE `doctors` SET `phone`= %s ,`qualification`= %s ,
                       `specialization`= %s ,`experience`= %s ,`timing_from`= %s ,
                       `timing_to`= %s ,`address`= %s ,`city`= %s  WHERE doctor_id = %s""",
                       (data['phone'],data['qualification'],data['specialization'],
                        data['experience'],data['timing_from'],data['timing_to'],
                        data['address'],data['city'],doctor_id))
        
        con.commit()
        con.close()
        return jsonify(success = True , message = "Profile updated successfully!")
    
    cursor.execute("SELECT * FROM doctors WHERE doctor_id = %s",(doctor_id,))
    doctor = cursor.fetchone()
    con.close()
    return render_template("doctor/doctor_profile.html",doctor = doctor)

@app.route('/doctor/doctor_add_schedule',methods = ['GET','POST'])
def doctor_add_schedule():
    if not session.get('doctor_logged_in'):
        flash("Please login to continue.")
        return redirect('/doctor/doctor_login')
    
    doctor_id = session['doctor_id']
    con = get_db_connection()
    cursor = con.cursor()

    if request.method == 'POST':
        data = request.get_json()
        day = data.get('day')
        from_time = data.get('from_time')
        to_time = data.get('to_time')

        cursor.execute("SELECT * FROM doctor_schedule WHERE doctor_id = %s AND day = %s",(doctor_id,day))
        existing = cursor.fetchone()

        if existing:
            con.close()
            return jsonify(success = False , message = "Schedule for this day already exist!")
        
        cursor.execute("INSERT INTO doctor_schedule (doctor_id,day,from_time,to_time) VALUES(%s,%s,%s,%s)",
                       (doctor_id,day,from_time,to_time))
        con.commit()
        con.close()
        return jsonify(success = True , message = "Schedule added successfully!")
    return render_template("doctor/doctor_add_schedule.html")

@app.route('/doctor/doctor_view_schedule')
def doctor_view_schedule():
    if not session.get('doctor_logged_in'):
        flash("Please login to continue.")
        return redirect('/doctor/doctor_login')
    
    doctor_id = session['doctor_id']
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT * FROM doctor_schedule WHERE doctor_id = %s ",(doctor_id,))
    schedules = cursor.fetchall()
    con.close()
    return render_template("doctor/doctor_view_schedule.html",schedules = schedules)

@app.route('/doctor/doctor_edit_schedule/<int:schedule_id>')
def doctor_edit_schedule(schedule_id):
    if not session.get('doctor_logged_in'):
        flash("Please login to continue.")
        return redirect('/doctor/doctor_login')
    
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT * FROM doctor_schedule WHERE id = %s AND doctor_id = %s", (schedule_id, session['doctor_id']))
    schedule = cursor.fetchone()
    con.close()

    if not schedule:
        flash("Schedule not found!", "danger")
        return redirect('/doctor/doctor_view_schedule')

    def format_time(t):
        t_str = str(t)
        parts = t_str.split(":")
        if len(parts) >= 2:
            hour = parts[0].zfill(2)
            minute = parts[1].zfill(2)
            return f"{hour}:{minute}"
        return "00:00"

    from_time = format_time(schedule['from_time'])
    to_time = format_time(schedule['to_time'])

    return render_template("doctor/doctor_edit_schedule.html", schedule=schedule, from_time=from_time, to_time=to_time)

@app.route('/doctor/doctor_update_schedule/<int:schedule_id>',methods=['POST'])
def doctor_update_schedule(schedule_id):
    if not session.get('doctor_logged_in'):
        flash("Please login to continue.")
        return redirect('/doctor/doctor_login')
    
    data = request.get_json()
    day = data.get('day')
    from_time = data.get('from_time')
    to_time = data.get('to_time')

    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    
    cursor.execute("""UPDATE doctor_schedule SET day = %s, from_time = %s, to_time = %s WHERE id = %s AND doctor_id = %s""",
                   (day,from_time,to_time,schedule_id,session['doctor_id']))
    con.commit()
    con.close()

    return jsonify({'success': True, 'message': 'Schedule updated successfully'})

@app.route('/doctor/doctor_delete_schedule/<int:schedule_id>')
def doctor_delete_schedule(schedule_id):
    if not session.get('doctor_logged_in'):
        flash("Pleae login to continue.")
        return redirect('/doctor/doctor_login')
    
    con = get_db_connection()
    cursor = con.cursor()
    cursor.execute("DELETE FROM doctor_schedule WHERE id = %s AND doctor_id = %s",
                   (schedule_id,session['doctor_id']))
    con.commit()
    con.close()
    flash("Schedule deleted successfully!","success")
    return redirect('/doctor/doctor_view_schedule')

@app.route('/doctor/doctor_dashboard')
def doctor_dashboard():
    if not session.get('doctor_logged_in'):
        flash("Please login to continue!")
        return redirect('/doctor/doctor_login')
    
    doctor_id = session['doctor_id']
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    today = date.today()

    # Stats widgets
    cursor.execute("SELECT COUNT(*) AS total FROM appointment WHERE doctor_id = %s", (doctor_id,))
    total_appointments = cursor.fetchone()['total']

    cursor.execute("SELECT COUNT(*) AS today_count FROM appointment WHERE doctor_id = %s AND appointment_date = %s", (doctor_id, today))
    today_patients = cursor.fetchone()['today_count']

    cursor.execute("SELECT COUNT(*) AS upcoming FROM appointment WHERE doctor_id = %s AND appointment_date > %s", (doctor_id, today))
    upcoming_appointments = cursor.fetchone()['upcoming']

    cursor.execute("SELECT COUNT(*) AS completed FROM appointment WHERE doctor_id = %s AND appointment_date = %s AND status = 'Completed'", (doctor_id, today))
    completed_appointments = cursor.fetchone()['completed']

    #upcoming appointment list
    cursor.execute("""SELECT a.appointment_id , u.name AS patient_name ,
                   a.appointment_date , a.appointment_time , a.status FROM appointment a
                   JOIN users u ON a.user_id = u.user_id WHERE a.doctor_id = %s AND a.appointment_date >= CURDATE()
                   ORDER BY a.appointment_date , a.appointment_time LIMIT 10 """,(doctor_id,))
    upcoming_appt_list = cursor.fetchall()

    #todays appointment
    cursor.execute("""SELECT u.name AS patient_name , a.appointment_time , a.status FROM appointment a
                   JOIN users u ON a.user_id = u.user_id WHERE a.doctor_id = %s 
                   AND a.appointment_date = CURDATE() ORDER BY a.appointment_time ASC""",(doctor_id,))
    today_appointments = cursor.fetchall()

    return render_template("doctor/doctor_dashboard.html",total_appointments = total_appointments,
                         today_patients = today_patients, upcoming_appointments = upcoming_appointments,
                           completed_appointments = completed_appointments , upcoming_appt_list = upcoming_appt_list,
                             today_appointments = today_appointments  )

@app.route('/')
def dashboard():
    return render_template("user/dashboard.html") 

@app.route('/user/register',methods = ['GET','POST'])
def register():
    if request.method == 'POST':
        data = request.get_json()
        name = data.get('name','').strip()
        email = data.get('email','').strip()
        phone = data.get('phone','').strip()
        password = data.get('password','').strip()
        hashed = generate_password_hash(password)

        con = get_db_connection()
        cursor = con.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE email = %s",(email,))
        existing = cursor.fetchone()

        if existing:
            con.close()
            return jsonify(success = False,message = "Email already exist!")
        cursor.execute("INSERT INTO users (name,email,password,phone) VALUES(%s,%s,%s,%s)",(name,email,hashed,phone))
        con.commit()
        con.close()
        return jsonify(success = True,message = "Registration Successful! Please login.",redirect = "/user/login")
    return render_template("user/register.html")

@app.route('/user/login',methods = ['GET','POST'])
def login():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email','').strip()
        password = data.get('password','').strip()
        con = get_db_connection()
        cursor = con.cursor()
        cursor.execute("SELECT * FROM users WHERE email = %s",(email,))
        user = cursor.fetchone()
        con.close()

        if user and check_password_hash(user[3],password):
            otp = str(random.randint(100000,999999))
            session['user_id'] = user[0]
            session['2fa_otp'] = otp
            session['otp_time'] = datetime.now().timestamp()
            session['otp_email'] = email
            email_status = send_otp_via_email(email,otp)

            if email_status:
                return jsonify(success = True,message = "OTP sent successfully! Please verify.",redirect = "/user/verify_otp")
            else:
                return jsonify(success = False,message = "Failed to send OTP. Please try again.")
        else:
            return jsonify(success = False, message = "Invalid email or password.",redirect = "/user/login")
    return render_template("user/login.html")    

@app.route('/user/verify_otp',methods = ['GET','POST'])
def verify_otp():
    if request.method == 'POST':
        data = request.get_json()
        entered_otp = data.get('otp','').strip()
        correct_otp = session.get('2fa_otp')
        otp_time_ts = session.get('otp_time')

        if not correct_otp or not otp_time_ts:
            return jsonify(success = False,message = "OTP expired or not found.Please login again.")
        
        otp_time = datetime.fromtimestamp(otp_time_ts)
        if datetime.now() - otp_time > timedelta(minutes=5):
            session.pop('2fa_otp',None)
            session.pop('otp_time',None)
            return jsonify(success = False,message = "OTP expired! Please login again.")
        
        if entered_otp == correct_otp:
            session.pop('2fa_otp',None)
            session.pop('otp_time',None)
            session['logged_in'] = True
            return jsonify(success = True,message = "OTP Verified Successfully!",redirect = "/")
        else:
            return jsonify(success =False,message = "Incorrect OTP! Please try again.")
    return render_template("user/verify_otp.html")    

@app.route('/user/forgot_password', methods = ['GET','POST'])
def forgot_password():
    if request.method == 'POST':
        data = request.get_json()
        email = data.get('email','').strip()
        con = get_db_connection()
        cursor = con.cursor(dictionary=True)
        cursor.execute("SELECT * FROM users WHERE email = %s",(email,))
        user = cursor.fetchone()
        con.close()

        if not user:
            return jsonify(success = False, message = "Email not registered!")
        
        otp = str(random.randint(100000,999999))
        session['reset_email'] = email
        session['reset_otp'] = otp
        session['reset_otp_time'] = datetime.now().timestamp()
        email_status = send_otp_via_email(email,otp)

        if email_status:
            return jsonify(success = True,message = "OTP sent successful!",redirect = "/user/verify_reset_otp")
        else:
            return jsonify(success = False,message = "Failed to send OTP. Please try again.")
    return render_template("user/forgot_password.html")   

@app.route('/user/verify_reset_otp',methods = ['GET','POST'])
def verify_reset_otp():
    if request.method == 'POST':
        data = request.get_json()
        entered_otp = data.get('otp','').strip()
        correct_otp = session.get('reset_otp')
        otp_time_ts = session.get('reset_otp_time')

        if not correct_otp or not otp_time_ts:
            return jsonify(success = True,message = "OTP expired or not found. Try again")
        
        otp_time = datetime.fromtimestamp(otp_time_ts)
        if datetime.now() - otp_time > timedelta(minutes=5):
            session.pop('reset_otp',None)
            session.pop('reset_otp_time',None)
            return jsonify(success = True, message = "OTP expired! Please request again.")
        
        if entered_otp == correct_otp:
            session.pop('reset_otp',None)
            session.pop('reset_otp_time',None)
            session['reset_otp_verified'] = True
            return jsonify(success = True,message = "OTP Verified Successfully!",redirect = "/user/reset_password")
        else:
            return jsonify(success = False,message = "Incorrect OTP. Please try again.")
        
    return render_template("user/verify_reset_otp.html")

@app.route('/user/reset_password',methods = ['GET','POST'])
def reset_password():
    if request.method == 'POST':
        if not session.get('reset_otp_verified'):
            return jsonify(success = False,message = "Unauthorized access")
        data = request.get_json()
        new_password = data.get('new_password','').strip()
        confirm_password = data.get('confirm_password','').strip()

        if new_password != confirm_password:
            return jsonify(success = False,message = "Password do not match!")
        
        hashed = generate_password_hash(new_password)
        email = session.get('reset_email')
        con = get_db_connection()
        cursor = con.cursor(dictionary=True)
        cursor.execute("UPDATE users SET password = %s WHERE email = %s",(hashed,email))
        con.commit()
        con.close()

        session.pop('reset_email',None)
        session.pop('reset_otp',None)
        session.pop('reset_otp_time',None)
        session.pop('reset_otp_verified',None)
        return jsonify(success = True,message = "Password Reset Successful! Please Login",redirect = "/user/login")
    return render_template("user/reset_password.html")

@app.route('/user/logout')
def logout():
    session.clear()
    flash("Logout Successful!")
    return redirect('/user/login')

@app.route('/user/submit_review',methods = ['POST','GET'])
def submit_review():
    data = request.get_json()
    name = data.get('name')
    rating = data.get('rating')
    comment = data.get('comment')
    created_at = datetime.now()

    con = get_db_connection()
    cursor = con.cursor()
    cursor.execute("INSERT INTO review (name,rating,comment,created_at) VALUES(%s,%s,%s,%s)",(name,rating,comment,created_at))
    con.commit()
    con.close()
    return jsonify(success = True , message = "Your review has been submitted!")

@app.route('/user/about')
def about():
    return render_template('user/about.html')

@app.route('/user/service')
def service():
    return render_template('user/service.html')

@app.route('/user/department')
def department():
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT name,description,image FROM department")
    department = cursor.fetchall()
    con.close()
    return render_template("user/department.html",department = department)

@app.route('/user/doctor_list')
def doctor_list():
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    query = """
        SELECT d.*, dept.name AS department_name
        FROM doctors d
        LEFT JOIN department dept ON d.department_id = dept.department_id
        WHERE d.status = 'Active'
    """
    cursor.execute(query)
    doctors = cursor.fetchall()
    con.close()
    print("Fetched Doctors:", doctors)  
    return render_template('user/doctor_list.html', doctors=doctors)

@app.route('/user/doctor_schedule/<int:doctor_id>')
def doctor_schedule(doctor_id):
    con = get_db_connection()
    cursor = con.cursor(dictionary=True)
    cursor.execute("SELECT * FROM doctor_schedule WHERE doctor_id = %s",(doctor_id,))
    schedule = cursor.fetchall()

    for s in schedule:
        s['from_time'] = datetime.strptime(str(s['from_time']), '%H:%M:%S').strftime('%I:%M %p')
        s['to_time'] = datetime.strptime(str(s['to_time']), '%H:%M:%S').strftime('%I:%M %p')

    return render_template('user/doctor_schedule.html',schedule = schedule,doctor_id=doctor_id)  

from flask import request, redirect, flash, url_for, session

@app.route('/book_appointment/<int:doctor_id>', methods=['POST'])
def book_appointment(doctor_id):
    if 'user_id' not in session:
        flash('Please login first to book an appointment.', 'warning')
        return redirect(url_for('login'))

    user_id = session['user_id']
    name = request.form['name']
    phone = request.form['phone']
    date = request.form['date']
    time = request.form['time']
    message = request.form.get('message', '')

    con = get_db_connection()
    cursor = con.cursor()
    cursor.execute("""
        INSERT INTO appointment (user_id, doctor_id, appointment_date, appointment_time, status, created_at)
        VALUES (%s, %s, %s, %s, %s, NOW())
    """, (user_id, doctor_id, date, time, 'pending'))
    con.commit()
    cursor.close()
    con.close()

    flash('Appointment booked successfully!', 'success')
    return redirect(url_for('doctor_schedule', doctor_id=doctor_id))


if __name__ == '__main__':
    app.run(debug=True)