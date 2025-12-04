"""
Dataset Handler for Phishing Detection
Utilities for loading, preprocessing, and managing phishing datasets
"""

import pandas as pd
import numpy as np
from sklearn.model_selection import train_test_split
from phishing_detector import PhishingDetector
import os


def load_dataset_from_csv(filepath):
    """
    Load phishing dataset from CSV file
    Expected format: URL, Label (0=legitimate, 1=phishing)
    """
    try:
        df = pd.read_csv(filepath)
        print(f"Loaded dataset: {len(df)} samples")
        return df
    except Exception as e:
        print(f"Error loading dataset: {e}")
        return None


def extract_features_from_urls(urls, labels=None, check_online=False):
    """
    Extract features from a list of URLs
    
    Args:
        urls (list): List of URLs
        labels (list): Optional list of labels
        check_online (bool): Whether to check online features
    
    Returns:
        pd.DataFrame: DataFrame with extracted features
    """
    detector = PhishingDetector()
    
    data = []
    valid_labels = []
    
    print(f"Extracting features from {len(urls)} URLs...")
    
    for i, url in enumerate(urls):
        if (i + 1) % 100 == 0:
            print(f"  Processed {i + 1}/{len(urls)} URLs")
        
        features = detector.extract_features(url, check_online)
        if features:
            data.append(features)
            if labels is not None:
                valid_labels.append(labels[i])
    
    df = pd.DataFrame(data)
    
    if labels is not None:
        df['label'] = valid_labels
    
    print(f"Successfully extracted features from {len(df)} URLs")
    return df


def create_phishing_dataset():
    """
    Create a comprehensive phishing dataset with realistic URLs
    This generates a balanced dataset with various phishing patterns
    """
    print("Creating comprehensive phishing dataset...")
    
    # Legitimate URL patterns
    legitimate_domains = [
        'google.com', 'github.com', 'microsoft.com', 'amazon.com',
        'wikipedia.org', 'stackoverflow.com', 'reddit.com', 'linkedin.com',
        'apple.com', 'netflix.com', 'twitter.com', 'facebook.com',
        'youtube.com', 'instagram.com', 'pinterest.com', 'ebay.com',
        'walmart.com', 'target.com', 'bestbuy.com', 'dropbox.com'
    ]
    
    legitimate_paths = [
        '', '/about', '/products', '/services', '/contact',
        '/blog', '/news', '/help', '/support', '/documentation',
        '/user/profile', '/search?q=test', '/category/items',
        '/account/settings', '/api/v1/users'
    ]
    
    # Phishing URL patterns (realistic examples)
    phishing_patterns = [
        # IP-based URLs
        'http://192.168.1.1/paypal/login.php',
        'http://172.16.0.1/banking/secure/verify.html',
        'http://10.0.0.1/microsoft/account/update.asp',
        
        # Suspicious TLDs
        'http://paypal-verify.tk/login',
        'http://amazon-security.ml/update',
        'http://apple-support.ga/unlock',
        'http://microsoft-account.cf/verify',
        'http://netflix-billing.gq/payment',
        'http://bank-secure.xyz/login',
        'http://verify-account.top/confirm',
        
        # Subdomain tricks
        'http://secure.paypal.phishing-site.com/login',
        'http://login.amazon.fake-domain.net/account',
        'http://www.apple.com.suspicious.tk/verify',
        'http://update.microsoft.malicious.ml/security',
        
        # Keyword stuffing
        'http://secure-login-verify-account-bank.com/update',
        'http://confirm-identity-security-check.net/login',
        'http://urgent-account-suspended-verify.org/unlock',
        
        # URL shorteners (often used in phishing)
        'http://bit.ly/phish123',
        'http://tinyurl.com/scam456',
        'http://goo.gl/malware789',
        
        # Misleading domains
        'http://paypa1.com/login',  # 1 instead of l
        'http://micros0ft.com/security',  # 0 instead of o
        'http://g00gle.com/signin',  # 00 instead of oo
        'http://arnaz0n.com/verify',  # character substitution
        
        # Long suspicious URLs
        'http://secure-banking-login.verify-account-now.update-details.confirm-identity.suspicious.tk/login?user=victim&session=stolen',
        
        # URLs with @ symbol
        'http://legitimate-site.com@phishing-site.com/login',
        'http://user@192.168.1.1/secure/banking.php',
    ]
    
    urls = []
    labels = []
    
    # Generate legitimate URLs (500 samples)
    for _ in range(500):
        protocol = np.random.choice(['http://', 'https://'], p=[0.2, 0.8])
        domain = np.random.choice(legitimate_domains)
        path = np.random.choice(legitimate_paths)
        
        # Add some variations
        if np.random.random() > 0.7:
            subdomain = np.random.choice(['www', 'mail', 'blog', 'api', 'cdn'])
            domain = f"{subdomain}.{domain}"
        
        url = f"{protocol}{domain}{path}"
        urls.append(url)
        labels.append(0)  # Legitimate
    
    # Generate phishing URLs (500 samples)
    # Use base patterns and add variations
    for _ in range(500):
        base_pattern = np.random.choice(phishing_patterns)
        
        # Add random parameters sometimes
        if np.random.random() > 0.7:
            params = np.random.choice([
                '?id=12345',
                '?user=victim&pass=steal',
                '?session=abc123&token=xyz',
                '?verify=true&account=suspended'
            ])
            base_pattern += params
        
        urls.append(base_pattern)
        labels.append(1)  # Phishing
    
    # Create DataFrame
    df = pd.DataFrame({
        'url': urls,
        'label': labels
    })
    
    # Shuffle
    df = df.sample(frac=1, random_state=42).reset_index(drop=True)
    
    print(f"Created dataset with {len(df)} URLs")
    print(f"  Legitimate: {(df['label'] == 0).sum()}")
    print(f"  Phishing:   {(df['label'] == 1).sum()}")
    
    return df


def save_dataset(df, filepath='phishing_dataset.csv'):
    """Save dataset to CSV file"""
    df.to_csv(filepath, index=False)
    print(f"Dataset saved to {filepath}")


def load_and_prepare_data(filepath=None, test_size=0.2, random_state=42):
    """
    Load and prepare data for training
    
    Args:
        filepath (str): Path to CSV file with URLs and labels
        test_size (float): Proportion of test set
        random_state (int): Random seed
    
    Returns:
        tuple: X_train, X_test, y_train, y_test
    """
    if filepath and os.path.exists(filepath):
        print(f"Loading dataset from {filepath}...")
        df = pd.read_csv(filepath)
    else:
        print("Creating new dataset...")
        df = create_phishing_dataset()
    
    # Extract features
    detector = PhishingDetector()
    
    print("\nExtracting features...")
    features_list = []
    valid_labels = []
    
    for idx, row in df.iterrows():
        if (idx + 1) % 100 == 0:
            print(f"  Processed {idx + 1}/{len(df)} URLs")
        
        features = detector.extract_features(row['url'], check_online=False)
        if features:
            features_list.append(features)
            valid_labels.append(row['label'])
    
    X = pd.DataFrame(features_list)
    y = pd.Series(valid_labels)
    
    # Split data
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=test_size, random_state=random_state, stratify=y
    )
    
    print(f"\nData prepared:")
    print(f"  Training set: {len(X_train)} samples")
    print(f"  Test set:     {len(X_test)} samples")
    print(f"  Features:     {X.shape[1]}")
    
    return X_train, X_test, y_train, y_test


if __name__ == "__main__":
    # Create and save a sample dataset
    print("="*60)
    print("PHISHING DATASET GENERATOR")
    print("="*60)
    
    # Create dataset
    df = create_phishing_dataset()
    
    # Save raw URLs
    save_dataset(df, 'phishing_urls.csv')
    
    # Extract features and save
    print("\nExtracting features from all URLs...")
    features_df = extract_features_from_urls(df['url'].tolist(), df['label'].tolist())
    save_dataset(features_df, 'phishing_features.csv')
    
    print("\n" + "="*60)
    print("Dataset creation complete!")
    print("="*60)
    print("\nGenerated files:")
    print("  • phishing_urls.csv     - Raw URLs with labels")
    print("  • phishing_features.csv - Extracted features ready for training")
    print("\nYou can now train the model using:")
    print("  python train_model.py")
