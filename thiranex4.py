from flask import Flask, render_template, request, redirect
from flask import session, flash
import sqlite3
import bcrypt

app = Flask(__name__)

app.secret_key = "change_this_to_random_secret"

# ---------------------
# Database Connection
# ---------------------

def get_db():

    conn = sqlite3.connect("database.db")
    conn.row_factory = sqlite3.Row

    return conn


# ---------------------
# Registration
# ---------------------

@app.route('/register', methods=['GET','POST'])
def register():

    if request.method == 'POST':

        username = request.form['username'].strip()
        email = request.form['email'].strip()
        password = request.form['password']

        # Basic Validation
        if len(username) < 3:
            flash("Username too short")
            return redirect('/register')

        if len(password) < 8:
            flash("Password must be 8+ characters")
            return redirect('/register')

        hashed_password = bcrypt.hashpw(
            password.encode('utf-8'),
            bcrypt.gensalt()
        )

        conn = get_db()

        try:

            conn.execute(
                '''
                INSERT INTO users
                (username,email,password)
                VALUES (?,?,?)
                ''',
                (
                    username,
                    email,
                    hashed_password
                )
            )

            conn.commit()

            flash("Registration Successful")

            return redirect('/login')

        except:

            flash("User already exists")

        finally:

            conn.close()

    return render_template('register.html')


# ---------------------
# Login
# ---------------------

@app.route('/login', methods=['GET','POST'])
def login():

    if request.method == 'POST':

        username = request.form['username']
        password = request.form['password']

        conn = get_db()

        user = conn.execute(
            '''
            SELECT * FROM users
            WHERE username = ?
            ''',
            (username,)
        ).fetchone()

        conn.close()

        if user:

            stored_password = user['password']

            if bcrypt.checkpw(
                password.encode('utf-8'),
                stored_password
            ):

                session['user_id'] = user['id']
                session['username'] = user['username']

                return redirect('/dashboard')

        flash("Invalid Credentials")

    return render_template('login.html')


# ---------------------
# Dashboard
# ---------------------

@app.route('/dashboard')
def dashboard():

    if 'user_id' not in session:
        return redirect('/login')

    return render_template(
        'dashboard.html',
        username=session['username']
    )


# ---------------------
# Logout
# ---------------------

@app.route('/logout')
def logout():

    session.clear()

    flash("Logged out successfully")

    return redirect('/login')


if __name__ == '__main__':
    app.run(debug=True)