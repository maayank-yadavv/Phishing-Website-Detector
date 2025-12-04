# Phishing Website Detector - Quick Start Guide

## 🚀 Getting Started in 3 Steps

### Step 1: Install Dependencies
```bash
pip install -r requirements.txt
```

### Step 2: Train the Model
```bash
python phishing_detector.py
```

This generates:
- Sample dataset with 1000 URLs
- Trained model saved as `phishing_model.pkl`
- Training metrics showing 95%+ accuracy

### Step 3: Start Detecting Phishing Sites

#### Option A: Web Interface (Recommended)
```bash
python app.py
```
Then open http://localhost:5000 in your browser

#### Option B: Command Line
```bash
# Single URL
python detect.py -u http://suspicious-site.com

# Interactive mode
python detect.py -i

# Batch processing
python detect.py -b urls.txt
```

## 📝 Quick Examples

### Check a Legitimate Site
```bash
python detect.py -u https://www.google.com
```

### Check a Suspicious Site
```bash
python detect.py -u http://paypal-verify.tk/login
```

### Show Detailed Analysis
```bash
python detect.py -u http://example.com -f
```

## 🎯 Common Tasks

### Train with Custom Data
```python
from phishing_detector import PhishingDetector
import pandas as pd

# Load your data (CSV with 'url' and 'label' columns)
df = pd.read_csv('your_data.csv')

detector = PhishingDetector()
# Extract features and train
# (See full example in README.md)
```

### Use in Your Python Code
```python
from phishing_detector import PhishingDetector

detector = PhishingDetector()
detector.load_model('phishing_model.pkl')

result = detector.predict('http://suspicious-site.com')
print(f"Prediction: {result['prediction']}")
print(f"Confidence: {result['confidence']*100:.1f}%")
```

## 🆘 Troubleshooting

**Model not found error?**
→ Run `python phishing_detector.py` to train the model first

**Import errors?**
→ Install all dependencies: `pip install -r requirements.txt`

**Web interface not starting?**
→ Make sure Flask is installed and port 5000 is available

## 📚 Learn More

- Read `README.md` for complete documentation
- Check the code comments for technical details
- Visit http://localhost:5000/about for more information

## ⚠️ Important Notes

- This tool provides probabilistic predictions, not guarantees
- Always verify suspicious sites through multiple sources
- Never enter credentials on flagged phishing sites
- Keep the model updated with new phishing patterns

---

**Need Help?** Check README.md for detailed documentation and examples.
