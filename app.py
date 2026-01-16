import os
import sys
import datetime
import hashlib
import uuid
import magic
import re
import math
import binascii
from functools import wraps

from flask import (
    Flask, request, send_file, render_template,
    abort, session, redirect, url_for, flash, jsonify
)
from flask_mysqldb import MySQL
import MySQLdb.cursors
from werkzeug.security import generate_password_hash, check_password_hash
from dotenv import load_dotenv
from reportlab.lib.pagesizes import letter
from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import inch

load_dotenv()

app = Flask(__name__)

app.secret_key = os.environ.get('FLASK_SECRET_KEY', 'default_fallback_secret_key') 
app.config['MYSQL_HOST'] = os.environ.get('MYSQL_HOST', 'localhost')
app.config['MYSQL_USER'] = os.environ.get('MYSQL_USER')
app.config['MYSQL_PASSWORD'] = os.environ.get('MYSQL_PASSWORD')
app.config['MYSQL_DB'] = os.environ.get('MYSQL_DB') 
app.config['MYSQL_CURSORCLASS'] = 'DictCursor'


mysql = MySQL(app)

@app.context_processor
def inject_now():
    """Injects the current year into all templates."""
    return {'current_year': datetime.datetime.now().year}


data_dir = "evidence_files"
os.makedirs(data_dir, exist_ok=True)
case_data = {}  



def get_file_metadata(filepath):
    """Extracts metadata from a file."""
    try:
        stats = os.stat(filepath)
        metadata = {
            "Filename": os.path.basename(filepath),
            "File Size": stats.st_size,
            "Last Modified": datetime.datetime.fromtimestamp(stats.st_mtime).strftime('%Y-%m-%d %H:%M:%S'),
            "Created": datetime.datetime.fromtimestamp(stats.st_ctime).strftime('%Y-%m-%d %H:%M:%S'),
        }
        
        try:
            mime_type = magic.from_file(filepath, mime=True)
            desc_mime = magic.from_file(filepath)
            metadata["MIME Type"] = mime_type
            metadata["File Description"] = desc_mime
        except Exception as magic_e:
            metadata["File Type Error"] = f"Could not determine file type: {magic_e}"

        return metadata
    except FileNotFoundError:
        return {"Error": "File not found."}
    except Exception as e:
        return {"Error": f"Unable to retrieve metadata: {e}"}

def calculate_entropy(data):
    """Calculates the Shannon entropy of a byte sequence."""
    if not data:
        return 0
    entropy = 0
    for x in range(256):
        p_x = float(data.count(x)) / len(data)
        if p_x > 0:
            entropy += - p_x * math.log(p_x, 2)
    return entropy

def generate_pdf_report(filepath, analysis_results=None):
    """Generates a PDF report with file details and analysis results."""
    metadata = get_file_metadata(filepath)
    if "Error" in metadata and metadata["Error"] == "File not found.":
        return None

    pdf_filename = os.path.splitext(os.path.basename(filepath))[0] + "_report.pdf"
    pdf_path = os.path.join(data_dir, pdf_filename) 
    doc = SimpleDocTemplate(pdf_path, pagesize=letter)
    styles = getSampleStyleSheet()
    story = []

    story.append(Paragraph("File Analysis Report", styles['h1']))
    story.append(Spacer(1, 0.2 * inch))

    story.append(Paragraph("<b>File Metadata:</b>", styles['h2']))
    if "Error" in metadata:
         story.append(Paragraph(f"<b>Error retrieving metadata:</b> {metadata['Error']}", styles['Normal']))
    else:
        for key, value in metadata.items():
            story.append(Paragraph(f"<b>{key}:</b> {str(value)}", styles['Normal']))
            story.append(Spacer(1, 0.1 * inch))

    if analysis_results:
        story.append(Spacer(1, 0.2 * inch))
        story.append(Paragraph("<b>Analysis Results:</b>", styles['h2']))
        story.append(Spacer(1, 0.1 * inch))
        if isinstance(analysis_results, dict):
            if 'Error' in analysis_results:
                 story.append(Paragraph(f"<b>Analysis Error:</b> {analysis_results['Error']}", styles['Normal']))
                 story.append(Spacer(1, 0.1 * inch))
            
            # Custom formatting for specific types
            if 'hex_dump' in analysis_results:
                story.append(Paragraph("<b>Hex Dump (First 512 Bytes):</b>", styles['h3']))
                hex_content = analysis_results['hex_dump'].replace('\n', '<br/>')
                story.append(Paragraph(f"<font face='Courier'>{hex_content}</font>", styles['Normal']))
                story.append(Spacer(1, 0.1 * inch))

            if 'entropy_score' in analysis_results:
                score = analysis_results['entropy_score']
                story.append(Paragraph(f"<b>Shannon Entropy Score:</b> {score:.4f} / 8.0000", styles['Normal']))
                verdict = "Low (Likely Text/Data)"
                if score > 7.5: verdict = "Very High (Likely Encrypted or Compressed)"
                elif score > 5: verdict = "Medium (Mixed Data)"
                story.append(Paragraph(f"<b>Verdict:</b> {verdict}", styles['Normal']))
                story.append(Spacer(1, 0.1 * inch))

            if 'extracted_strings' in analysis_results:
                 story.append(Paragraph("<b>Extracted Strings (min 4 chars):</b>", styles['h3']))
                 if analysis_results['extracted_strings']:
                     display_strings = analysis_results['extracted_strings'][:50]
                     for item in display_strings:
                         try:
                             para_text = item.encode('utf-8', 'replace').decode('utf-8')
                             story.append(Paragraph(f"- {para_text}", styles['Code']))
                         except Exception:
                             story.append(Paragraph("- [unencodable string]", styles['Code']))
                     if len(analysis_results['extracted_strings']) > 50:
                         story.append(Paragraph("<i>... (truncated)</i>", styles['Normal']))
                 else:
                      story.append(Paragraph("No printable strings found.", styles['Normal']))
                 story.append(Spacer(1, 0.1 * inch))
            
            # Fallback for other keys
            for key, value in analysis_results.items():
                 if key not in ['extracted_strings', 'Error', 'hex_dump', 'entropy_score']: 
                     story.append(Paragraph(f"<b>{key}:</b> {str(value)}", styles['Normal']))
                     story.append(Spacer(1, 0.1 * inch))

        elif isinstance(analysis_results, list):
            for item in analysis_results:
                story.append(Paragraph(f"- {str(item)}", styles['Normal']))
                story.append(Spacer(1, 0.05 * inch))
        else:
            story.append(Paragraph(str(analysis_results), styles['Normal']))

    try:
        doc.build(story)
        return pdf_filename
    except Exception as pdf_e:
        print(f"Error generating PDF: {pdf_e}", file=sys.stderr) 
        return None

def login_required(f):
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if 'loggedin' not in session:
            flash('Please log in to access this page.', 'warning')
            return redirect(url_for('login', next=request.url))
        return f(*args, **kwargs)
    return decorated_function


@app.route('/login', methods=['GET', 'POST'])
def login():
    if 'loggedin' in session:
        return redirect(url_for('index'))
    if request.method == 'POST' and 'username' in request.form and 'password' in request.form:
        username = request.form['username']
        password = request.form['password']

        try:
            cursor = mysql.connection.cursor()
            cursor.execute('SELECT * FROM accounts WHERE username = %s', (username,))
            account = cursor.fetchone()
            cursor.close()

            if account and check_password_hash(account['password_hash'], password):
                session['loggedin'] = True
                session['id'] = account['id']
                session['username'] = account['username']
                next_page = request.args.get('next')
                if next_page and not next_page.startswith( ('/', url_for('index')) ): 
                    next_page = url_for('index')
                return redirect(next_page or url_for('index'))
            else:
                flash('Incorrect username or password!', 'danger')
        except Exception as e:
            print(f"Database error during login: {e}", file=sys.stderr)
            flash('An error occurred during login. Please try again.', 'danger')
    return render_template('login.html')


@app.route('/logout')
@login_required
def logout():
    session.pop('loggedin', None)
    session.pop('id', None)
    session.pop('username', None)
    session.pop('current_file_id', None)
    session.pop('current_filename', None)
    flash('You have been logged out.', 'info')
    return redirect(url_for('login'))


@app.route('/register', methods=['GET', 'POST'])
def register():
    if 'loggedin' in session:
        return redirect(url_for('index'))

    if request.method == 'POST': 
        username = request.form.get('username')
        password = request.form.get('password')
        email = request.form.get('email')
        if not username or not password or not email:
             flash('Please fill out all fields!', 'warning')
        elif not re.match(r'[^@]+@[^@]+\.[^@]+', email):
             flash('Invalid email address!', 'danger')
        elif not re.match(r'^[A-Za-z0-9_.-]+$', username):
             flash('Username must contain only letters, numbers, dots, underscores or hyphens!', 'danger')
        elif len(password) < 6:
             flash('Password must be at least 6 characters long!', 'warning')
        else:
            try:
                cursor = mysql.connection.cursor()
                cursor.execute('SELECT id FROM accounts WHERE username = %s OR email = %s', (username, email,))
                account = cursor.fetchone()

                if account:
                    flash('Account already exists with that username or email!', 'warning')
                else:
                    password_hash = generate_password_hash(password)
                    cursor.execute('INSERT INTO accounts (username, password_hash, email) VALUES (%s, %s, %s)',
                                   (username, password_hash, email))
                    mysql.connection.commit()
                    flash('You have successfully registered! Please log in.', 'success')
                    cursor.close()
                    return redirect(url_for('login'))

                cursor.close()
            except Exception as e:
                 print(f"Database error during registration: {e}", file=sys.stderr)
                 flash('An error occurred during registration. Please try again.', 'danger')
    return render_template('register.html')



@app.route('/', methods=['GET', 'POST'])
@login_required
def index():
    search_results = None

    if request.method == 'POST':
        if 'evidence-file' in request.files:
            file = request.files['evidence-file']
            if file.filename == '':
                if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                    return jsonify({'error': 'No file selected'}), 400
                flash('No file selected', 'warning')
            else:
                file_id = str(uuid.uuid4())
                safe_filename = file_id + "_" + file.filename
                file_path = os.path.join(data_dir, safe_filename)
                try:
                    file.save(file_path)
                    session['current_file_id'] = file_id
                    session['current_filename'] = file.filename
                    
                    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                        return jsonify({
                            'status': 'success',
                            'filename': file.filename,
                            'message': 'File uploaded successfully. Proceed to preserve or analyze.'
                        })

                    flash('File uploaded successfully. Proceed to preserve or analyze.', 'success')
                except Exception as e:
                    if request.headers.get('X-Requested-With') == 'XMLHttpRequest':
                        return jsonify({'error': f'Error saving file: {e}'}), 500
                    flash(f'Error saving file: {e}', 'danger')
                
                if request.headers.get('X-Requested-With') != 'XMLHttpRequest':
                    return redirect(url_for('index'))
                return jsonify({'status': 'error', 'message': 'Unknown error'}), 400

        elif 'case_id' in request.form and 'notes' in request.form:
            
            case_id = request.form['case_id']
            notes = request.form['notes']
            user_info = f"User: {session.get('username', 'unknown')}" 
            timestamp = datetime.datetime.now().strftime('%Y-%m-%d %H:%M')
            if case_id not in case_data:
                case_data[case_id] = []
            # Store structured data if possible, or string. Here keeping string for legacy compat, but structured easier for analytics
            # Format: "User: xxx (YYYY-MM-DD HH:MM): Note content"
            case_data[case_id].append(f"{user_info} ({timestamp}): {notes}")
            flash(f'Notes added to Case ID: {case_id}', 'info')
            return redirect(url_for('index'))

        elif 'search_query' in request.form:
            query = request.form['search_query']
            use_regex = 'use_regex' in request.form
            
            # Simple Time Extraction (e.g., AFTER:2025-01-01)
            time_filter_after = None
            if "AFTER:" in query:
                parts = query.split("AFTER:")
                query = parts[0].strip()
                try:
                    time_filter_after = datetime.datetime.strptime(parts[1].strip(), '%Y-%m-%d')
                except:
                    flash("Invalid date format for AFTER filter. Use YYYY-MM-DD.", "warning")

            results = {}
            for case, notes_list in case_data.items():
                case_matches = []
                for note in notes_list:
                    # Time Filter Check
                    if time_filter_after:
                        # Extract date from note (User: ... (YYYY-MM-DD HH:MM): ...)
                        try:
                            date_str = re.search(r'\((\d{4}-\d{2}-\d{2}) \d{2}:\d{2}\)', note).group(1)
                            note_date = datetime.datetime.strptime(date_str, '%Y-%m-%d')
                            if note_date < time_filter_after:
                                continue
                        except:
                            pass # Skip time filter if format doesn't match
                    
                    # Content Match
                    match = False
                    if use_regex:
                        try:
                            if re.search(query, note, re.IGNORECASE):
                                match = True
                        except re.error:
                             flash("Invalid Regex Pattern", "danger")
                             break
                    else:
                        if query.lower() in note.lower():
                            match = True
                    
                    if match:
                        case_matches.append(note)
                
                if case_matches:
                    results[case] = case_matches

            if not results:
                flash('No matching notes found.', 'info')
            search_results = results

    return render_template('index.html',
                           current_filename=session.get('current_filename'),
                           search_results=search_results)


@app.route('/preserve', methods=['POST'])
@login_required 
def preserve_evidence():
    if 'current_file_id' not in session:
        return jsonify({'error': 'No file selected for preservation.'}), 400 
    if 'algorithm' not in request.form:
        return jsonify({'error': 'No hashing algorithm selected.'}), 400 

    file_id = session['current_file_id']
    algorithm = request.form['algorithm']

    matching_files = [f for f in os.listdir(data_dir) if f.startswith(file_id + "_")]

    if not matching_files:
        session.pop('current_file_id', None) 
        session.pop('current_filename', None)
        return jsonify({'error': 'Uploaded file not found.'}), 404 

    file_path = os.path.join(data_dir, matching_files[0])

    if algorithm not in hashlib.algorithms_available:
         return jsonify({'error': f'Unsupported hashing algorithm: {algorithm}.'}), 400 
    hash_function = getattr(hashlib, algorithm)

    try:
        with open(file_path, 'rb') as f:
            file_hash = hash_function(f.read()).hexdigest()

        preservation_result = {
            'filename': session.get('current_filename', matching_files[0]), 
            'hash': file_hash,
            'algorithm': algorithm,
            'message': f"Preservation successful: {algorithm.upper()} hash generated."
        }
        
        return jsonify(preservation_result), 200 

    except FileNotFoundError:
        session.pop('current_file_id', None)
        session.pop('current_filename', None)
        return jsonify({'error': 'File disappeared before hashing.'}), 404
    except Exception as e:
        print(f"Error during hashing: {e}", file=sys.stderr) 
        return jsonify({'error': f'An unexpected error occurred during hashing.'}), 500 


@app.route('/analyze', methods=['POST'])
@login_required
def analyze_evidence():
    if 'current_file_id' not in session:
        flash('No file selected for analysis.', 'warning')
        return redirect(url_for('index'))
    if 'analysis_type' not in request.form:
        flash('No analysis type selected.', 'warning')
        return redirect(url_for('index'))

    file_id = session['current_file_id']
    analysis_type = request.form['analysis_type']
    matching_files = [f for f in os.listdir(data_dir) if f.startswith(file_id + "_")]

    if not matching_files:
        flash('Error: Uploaded file not found for analysis.', 'danger')
        session.pop('current_file_id', None)
        session.pop('current_filename', None)
        return redirect(url_for('index'))

    file_path = os.path.join(data_dir, matching_files[0])
    analysis_result = {} 

    try:
        if analysis_type == "metadata":
            pass
        elif analysis_type == "strings":
            try:
                extracted_strings = []
                with open(file_path, 'rb') as f: 
                     chunk_size = 1024 * 1024 
                     min_len = 4
                     current_string = bytearray()
                     while True:
                          chunk = f.read(chunk_size)
                          if not chunk:
                              break
                          for byte in chunk:
                              if 32 <= byte <= 126: 
                                  current_string.append(byte)
                              else:
                                  if len(current_string) >= min_len:
                                       extracted_strings.append(current_string.decode('ascii', errors='replace'))
                                  current_string = bytearray()
                     if len(current_string) >= min_len:
                          extracted_strings.append(current_string.decode('ascii', errors='replace'))

                analysis_result['extracted_strings'] = extracted_strings
            except Exception as read_e:
                 analysis_result['Error'] = f"Could not extract strings: {read_e}"
        
        elif analysis_type == "hexdump":
            try:
                with open(file_path, 'rb') as f:
                    content = f.read(512) # Read first 512 bytes
                
                # Format Hex Dump
                hex_output = []
                for i in range(0, len(content), 16):
                    chunk = content[i:i+16]
                    hex_str = binascii.hexlify(chunk).decode('ascii')
                    hex_groups = ' '.join(hex_str[j:j+2] for j in range(0, len(hex_str), 2))
                    
                    ascii_str = ''.join(chr(b) if 32 <= b <= 126 else '.' for b in chunk)
                    
                    hex_output.append(f"{i:08x}  {hex_groups:<48}  |{ascii_str}|")
                
                analysis_result['hex_dump'] = "\n".join(hex_output)
            except Exception as e:
                analysis_result['Error'] = f"Hex dump failed: {e}"

        elif analysis_type == "entropy":
            try:
                with open(file_path, 'rb') as f:
                    data = f.read()
                analysis_result['entropy_score'] = calculate_entropy(data)
            except Exception as e:
                analysis_result['Error'] = f"Entropy calculation failed: {e}"

        else:
            flash(f'Unsupported analysis type selected: {analysis_type}.', 'danger')
            return redirect(url_for('index'))

        report_filename = generate_pdf_report(file_path, analysis_result)

        if report_filename:
             report_path = os.path.join(data_dir, report_filename)
             if os.path.exists(report_path):
                  return send_file(report_path, as_attachment=True, download_name=report_filename)
             else:
                  flash('Error: Report generated but could not be found on server.', 'danger')
                  return redirect(url_for('index'))
        else:
             flash('Error: Could not generate PDF report.', 'danger')
             if 'Error' in analysis_result: 
                 flash(f"Analysis Error: {analysis_result['Error']}", 'danger')
             return redirect(url_for('index'))

    except FileNotFoundError:
         flash('Error: File disappeared before analysis.', 'danger')
         session.pop('current_file_id', None)
         session.pop('current_filename', None)
         return redirect(url_for('index'))
    except Exception as e:
        print(f"An unexpected error occurred during analysis: {e}", file=sys.stderr) 
        flash(f'An unexpected error occurred during analysis.', 'danger')
        return redirect(url_for('index'))

@app.route('/analytics')
@login_required
def analytics():
    # 1. Activity Heatmap Data (Hour of Day)
    activity_by_hour = {i: 0 for i in range(24)}
    
    # 2. Case Volume (Notes per Case)
    case_volume = {}
    
    # 3. Timeline Events
    timeline_events = []

    for case_id, notes in case_data.items():
        case_volume[case_id] = len(notes)
        for note in notes:
            # Parse timestamp if available
            try:
                # Format: "User: ... (YYYY-MM-DD HH:MM): Note"
                match = re.search(r'\((\d{4}-\d{2}-\d{2}) (\d{2}):\d{2}\)', note)
                if match:
                    hour = int(match.group(2))
                    activity_by_hour[hour] += 1
                    
                    event_date = match.group(0).strip('()')
                    content = note.split('): ', 1)[1] if '): ' in note else note
                    timeline_events.append({
                        'date': event_date,
                        'case': case_id,
                        'content': content[:50] + "..."
                    })
            except:
                pass

    # Sort timeline by date desc
    timeline_events.sort(key=lambda x: x['date'], reverse=True)

    return render_template('analytics.html', 
                           activity_data=list(activity_by_hour.values()),
                           case_labels=list(case_volume.keys()),
                           case_counts=list(case_volume.values()),
                           timeline=timeline_events[:10]) # Last 10 events

@app.route('/cases')
@login_required 
def view_cases():
    try:
        return render_template('cases.html', case_data=case_data)
    except Exception as e:
        print(f"Error rendering cases.html: {e}", file=sys.stderr)
        flash("Could not load the cases view.", "danger")
        return "Cases view is currently unavailable.", 500


if __name__ == '__main__':
    host = os.environ.get('FLASK_RUN_HOST', '127.0.0.1')
    port = int(os.environ.get('FLASK_RUN_PORT', 5000))
    debug = os.environ.get('FLASK_DEBUG', 'True').lower() in ['true', '1', 't'] 

    app.run(host=host, port=port, debug=debug)
