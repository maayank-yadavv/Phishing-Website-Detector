"""
Web Interface for Phishing Detection
Flask-based web application for interactive URL scanning
"""

from flask import Flask, render_template, request, jsonify
from phishing_detector import PhishingDetector
import os
import traceback

app = Flask(__name__)

# Error handlers
@app.errorhandler(405)
def method_not_allowed(e):
    return jsonify({
        'success': False,
        'error': 'Method not allowed. Please use POST for /api/check endpoint.'
    }), 405

@app.errorhandler(404)
def not_found(e):
    return jsonify({
        'success': False,
        'error': 'Endpoint not found'
    }), 404

@app.errorhandler(500)
def internal_error(e):
    return jsonify({
        'success': False,
        'error': 'Internal server error'
    }), 500

# Load model at startup
detector = PhishingDetector()
model_path = 'phishing_model.pkl'

try:
    if os.path.exists(model_path):
        detector.load_model(model_path)
        print(f"✓ Model loaded successfully from {model_path}")
    else:
        print(f"⚠ Warning: Model file {model_path} not found.")
        print(f"⚠ Please train the model first by running: python phishing_detector.py")
        print(f"⚠ The web interface will start, but predictions will fail until model is trained.")
except Exception as e:
    print(f"✗ Error loading model: {e}")
    print(f"⚠ The web interface will start, but predictions will fail until model is trained.")


@app.route('/')
def index():
    """Home page"""
    return render_template('index.html')


@app.route('/api/check', methods=['POST', 'OPTIONS'])
def check_url():
    """API endpoint to check URL"""
    # Handle preflight OPTIONS request
    if request.method == 'OPTIONS':
        return '', 204
        
    try:
        # Check if model is loaded
        if detector.model is None:
            return jsonify({
                'success': False,
                'error': 'Model not loaded. Please train the model first by running: python phishing_detector.py'
            }), 500
        
        # Get JSON data with error handling
        try:
            data = request.get_json(force=True)
        except Exception as json_error:
            return jsonify({
                'success': False,
                'error': f'Invalid JSON data: {str(json_error)}'
            }), 400
            
        if not data:
            return jsonify({
                'success': False,
                'error': 'Invalid request: No JSON data provided'
            }), 400
            
        url = data.get('url', '').strip()
        
        if not url:
            return jsonify({
                'success': False,
                'error': 'URL is required'
            }), 400
        
        # Add protocol if missing
        if not url.startswith(('http://', 'https://')):
            url = 'http://' + url
        
        # Predict
        result = detector.predict(url, check_online=False)
        
        return jsonify({
            'success': True,
            'result': result
        }), 200
        
    except Exception as e:
        print(f"Error in check_url: {str(e)}")  # Server-side logging
        print(traceback.format_exc())  # Full traceback
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/api/batch', methods=['POST', 'OPTIONS'])
def check_batch():
    """API endpoint to check multiple URLs"""
    # Handle preflight OPTIONS request
    if request.method == 'OPTIONS':
        return '', 204
        
    try:
        # Check if model is loaded
        if detector.model is None:
            return jsonify({
                'success': False,
                'error': 'Model not loaded. Please train the model first.'
            }), 500
            
        try:
            data = request.get_json(force=True)
        except Exception as json_error:
            return jsonify({
                'success': False,
                'error': f'Invalid JSON data: {str(json_error)}'
            }), 400
            
        if not data:
            return jsonify({
                'success': False,
                'error': 'Invalid request: No JSON data provided'
            }), 400
            
        urls = data.get('urls', [])
        
        if not urls:
            return jsonify({
                'success': False,
                'error': 'URLs list is required'
            }), 400
        
        results = []
        for url in urls:
            url = url.strip()
            if not url.startswith(('http://', 'https://')):
                url = 'http://' + url
            
            result = detector.predict(url, check_online=False)
            results.append(result)
        
        return jsonify({
            'success': True,
            'results': results
        }), 200
        
    except Exception as e:
        print(f"Error in check_batch: {str(e)}")  # Server-side logging
        print(traceback.format_exc())  # Full traceback
        return jsonify({
            'success': False,
            'error': str(e)
        }), 500


@app.route('/about')
def about():
    """About page"""
    return render_template('about.html')


if __name__ == '__main__':
    print("="*60)
    print("PHISHING DETECTOR WEB INTERFACE")
    print("="*60)
    print("\nStarting server...")
    print("Open your browser and navigate to: http://localhost:5000")
    print("\nPress Ctrl+C to stop the server")
    print("="*60)
    
    app.run(debug=True, host='0.0.0.0', port=5000)
