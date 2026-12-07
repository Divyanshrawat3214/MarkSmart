"""
Chatbot utilities for admin student statistics summary
"""
import os
import logging
from datetime import datetime
from models import StudentModel, AttendanceModel
from database import get_db
import config

logger = logging.getLogger(__name__)

def get_student_by_enroll_or_name(query):
    """Get student by enrollment number or name"""
    query = query.strip()
    if not query:
        return None
    
    student = StudentModel.get_by_enroll(query)
    if student:
        return student
    
    all_students = StudentModel.get_all()
    for s in all_students:
        if s.get('name', '').lower() == query.lower():
            return s
        if query.lower() in s.get('name', '').lower():
            return s
    
    return None

def compute_student_statistics(enroll_no):
    """Compute attendance statistics for a student"""
    student = StudentModel.get_by_enroll(enroll_no)
    if not student:
        return None
    
    with get_db() as conn:
        cursor = conn.cursor()
        cursor.execute('''
            SELECT date, time FROM attendance 
            WHERE enroll_no = ?  
            ORDER BY date ASC, time ASC
        ''', (str(enroll_no),))
        attendance_records = cursor.fetchall()
    
    if not attendance_records:
        return {
            'student': student,
            'total_days_present': 0,
            'total_days_absent':  0,
            'total_days_in_period': 0,
            'attendance_percentage':  0.0,
            'first_attendance_date': None,
            'last_attendance_date': None,
            'monthly_breakdown': {}
        }
    
    unique_dates = set()
    monthly_count = {}
    
    for record in attendance_records: 
        date_str = record['date']
        unique_dates.add(date_str)
        
        try:
            date_obj = datetime.strptime(date_str, '%Y-%m-%d')
            month_key = date_obj.strftime('%Y-%m')
            monthly_count[month_key] = monthly_count.get(month_key, 0) + 1
        except ValueError:
            logger.warning(f"Invalid date format:  {date_str}")
            pass
    
    first_date = min(unique_dates) if unique_dates else None
    last_date = max(unique_dates) if unique_dates else None
    
    first_record = attendance_records[0] if attendance_records else None
    last_record = attendance_records[-1] if attendance_records else None
    
    first_attendance_date = first_record['date'] if first_record else None
    last_attendance_date = last_record['date'] if last_record else None
    
    total_days_present = len(unique_dates)
    
    if first_date and last_date:
        try:
            start = datetime.strptime(first_date, '%Y-%m-%d')
            end = datetime.strptime(last_date, '%Y-%m-%d')
            total_days_in_period = (end - start).days + 1
            total_days_absent = max(0, total_days_in_period - total_days_present)
        except ValueError:
            logger.warning(f"Error calculating date range from {first_date} to {last_date}")
            total_days_in_period = total_days_present
            total_days_absent = 0
    else: 
        total_days_in_period = total_days_present
        total_days_absent = 0
    
    attendance_percentage = (total_days_present / total_days_in_period * 100) if total_days_in_period > 0 else 0.0
    
    return {
        'student': student,
        'total_days_present': total_days_present,
        'total_days_absent': total_days_absent,
        'total_days_in_period': total_days_in_period,
        'attendance_percentage': round(attendance_percentage, 2),
        'first_attendance_date': first_attendance_date,
        'last_attendance_date': last_attendance_date,
        'monthly_breakdown': monthly_count
    }

def generate_gemini_summary(stats_data):
    """Create an attendance summary; send only aggregate data when explicitly enabled."""
    student = stats_data.get('student') or {}
    identity = '{} ({})'.format(student.get('name', 'Student'), student.get('enroll_no', 'N/A'))
    local_summary = (
        '{}: attendance is {:.2f}% with {} day(s) present and {} day(s) absent over {} day(s).'
    ).format(identity, float(stats_data.get('attendance_percentage', 0)),
             int(stats_data.get('total_days_present', 0)),
             int(stats_data.get('total_days_absent', 0)),
             int(stats_data.get('total_days_in_period', 0)))

    if not config.GEMINI_API_KEY or not getattr(config, 'GEMINI_ALLOW_ATTENDANCE_DATA', False):
        return local_summary

    try:
        from google import genai
        client = genai.Client(api_key=config.GEMINI_API_KEY)
        # Do not send names, enrollment numbers, class identifiers, or individual dates.
        aggregate = {
            'total_days_present': int(stats_data.get('total_days_present', 0)),
            'total_days_absent': int(stats_data.get('total_days_absent', 0)),
            'total_days_in_period': int(stats_data.get('total_days_in_period', 0)),
            'attendance_percentage': float(stats_data.get('attendance_percentage', 0)),
            'monthly_breakdown': stats_data.get('monthly_breakdown', {})
        }
        prompt = (
            'Write a concise professional attendance observation using only these aggregate, pseudonymized statistics. '
            'Do not infer identity, causes, or facts not present in the data. Statistics: ' + str(aggregate)
        )
        response = client.models.generate_content(
            model=getattr(config, 'GEMINI_MODEL', 'gemini-3.8-flash'),
            contents=prompt
        )
        summary = (getattr(response, 'text', None) or '').strip()
        if not summary:
            return local_summary
        return identity + ': ' + summary
    except Exception as exc:
        logger.error('Gemini summary generation failed: %s', type(exc).__name__)
        return local_summary
