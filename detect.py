#!/usr/bin/env python3
"""
Real-time Phishing URL Detection Script
Quick command-line tool for detecting phishing websites
"""

import sys
import argparse
from phishing_detector import PhishingDetector
from colorama import Fore, Back, Style, init

# Initialize colorama
init(autoreset=True)


def print_banner():
    """Print ASCII art banner"""
    banner = f"""
{Fore.CYAN}╔═══════════════════════════════════════════════════════════╗
║                                                           ║
║         {Fore.RED}⚠  PHISHING WEBSITE DETECTOR  ⚠{Fore.CYAN}              ║
║                                                           ║
║         {Fore.WHITE}ML-Powered URL Security Scanner{Fore.CYAN}                ║
║                                                           ║
╚═══════════════════════════════════════════════════════════╝{Style.RESET_ALL}
    """
    print(banner)


def print_result(result):
    """Print detection result with color formatting"""
    print("\n" + "="*60)
    
    if result['prediction'] == 'PHISHING':
        print(f"{Back.RED}{Fore.WHITE} ⚠ PHISHING DETECTED ⚠ {Style.RESET_ALL}")
        print(f"\n{Fore.RED}This URL appears to be a PHISHING website!{Style.RESET_ALL}")
    else:
        print(f"{Back.GREEN}{Fore.WHITE} ✓ LEGITIMATE ✓ {Style.RESET_ALL}")
        print(f"\n{Fore.GREEN}This URL appears to be LEGITIMATE.{Style.RESET_ALL}")
    
    print("\n" + "-"*60)
    print(f"URL: {Fore.YELLOW}{result['url']}{Style.RESET_ALL}")
    print(f"Prediction: {Fore.CYAN}{result['prediction']}{Style.RESET_ALL}")
    print(f"Confidence: {Fore.CYAN}{result['confidence']*100:.2f}%{Style.RESET_ALL}")
    print(f"\nProbability Breakdown:")
    print(f"  • Phishing:   {Fore.RED}{result['phishing_probability']*100:.2f}%{Style.RESET_ALL}")
    print(f"  • Legitimate: {Fore.GREEN}{result['legitimate_probability']*100:.2f}%{Style.RESET_ALL}")
    
    # Risk assessment
    if result['phishing_probability'] >= 0.8:
        risk_level = f"{Fore.RED}CRITICAL{Style.RESET_ALL}"
        recommendation = "DO NOT visit this website or enter any credentials!"
    elif result['phishing_probability'] >= 0.6:
        risk_level = f"{Fore.YELLOW}HIGH{Style.RESET_ALL}"
        recommendation = "Avoid this website. High risk of phishing."
    elif result['phishing_probability'] >= 0.4:
        risk_level = f"{Fore.YELLOW}MEDIUM{Style.RESET_ALL}"
        recommendation = "Proceed with caution. Verify website authenticity."
    else:
        risk_level = f"{Fore.GREEN}LOW{Style.RESET_ALL}"
        recommendation = "Website appears safe, but always verify before entering sensitive data."
    
    print(f"\nRisk Level: {risk_level}")
    print(f"Recommendation: {recommendation}")
    print("="*60)


def print_features(features, top_n=10):
    """Print top suspicious features"""
    print("\n" + "-"*60)
    print(f"{Fore.CYAN}TOP SUSPICIOUS FEATURES:{Style.RESET_ALL}\n")
    
    suspicious_indicators = []
    
    if features.get('has_ip', 0) == 1:
        suspicious_indicators.append("• Contains IP address instead of domain name")
    
    if features.get('has_at_symbol', 0) == 1:
        suspicious_indicators.append("• Contains @ symbol (URL obfuscation)")
    
    if features.get('suspicious_tld', 0) == 1:
        suspicious_indicators.append("• Uses suspicious top-level domain (.tk, .ml, .ga, etc.)")
    
    if features.get('is_shortened', 0) == 1:
        suspicious_indicators.append("• Uses URL shortening service")
    
    if features.get('url_length', 0) > 75:
        suspicious_indicators.append(f"• Unusually long URL ({features['url_length']} characters)")
    
    if features.get('subdomain_count', 0) >= 3:
        suspicious_indicators.append(f"• Multiple subdomains ({features['subdomain_count']})")
    
    if features.get('suspicious_keyword_count', 0) > 0:
        suspicious_indicators.append(f"• Contains suspicious keywords ({features['suspicious_keyword_count']})")
    
    if features.get('has_https', 0) == 0:
        suspicious_indicators.append("• No HTTPS encryption")
    
    if features.get('domain_entropy', 0) > 4.5:
        suspicious_indicators.append(f"• High domain randomness (entropy: {features['domain_entropy']:.2f})")
    
    if suspicious_indicators:
        for indicator in suspicious_indicators[:top_n]:
            print(f"{Fore.YELLOW}{indicator}{Style.RESET_ALL}")
    else:
        print(f"{Fore.GREEN}No major suspicious indicators found.{Style.RESET_ALL}")
    
    print("-"*60)


def detect_url(url, model_path='phishing_model.pkl', show_features=False, check_online=False):
    """Detect if a URL is phishing"""
    try:
        # Load model
        detector = PhishingDetector()
        detector.load_model(model_path)
        
        # Predict
        print(f"\n{Fore.CYAN}Analyzing URL...{Style.RESET_ALL}")
        result = detector.predict(url, check_online=check_online)
        
        # Display result
        print_result(result)
        
        # Show features if requested
        if show_features:
            print_features(result['features'])
        
        return result
        
    except FileNotFoundError:
        print(f"\n{Fore.RED}Error: Model file '{model_path}' not found.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Please train the model first using: python phishing_detector.py{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Fore.RED}Error: {str(e)}{Style.RESET_ALL}")
        sys.exit(1)


def batch_detect(urls_file, model_path='phishing_model.pkl', output_file=None):
    """Detect phishing for multiple URLs from a file"""
    try:
        # Load model
        detector = PhishingDetector()
        detector.load_model(model_path)
        
        # Read URLs
        with open(urls_file, 'r') as f:
            urls = [line.strip() for line in f if line.strip()]
        
        print(f"\n{Fore.CYAN}Processing {len(urls)} URLs...{Style.RESET_ALL}\n")
        
        results = []
        for i, url in enumerate(urls, 1):
            print(f"[{i}/{len(urls)}] {url}")
            result = detector.predict(url)
            results.append(result)
            
            status = f"{Fore.RED}PHISHING{Style.RESET_ALL}" if result['prediction'] == 'PHISHING' else f"{Fore.GREEN}LEGITIMATE{Style.RESET_ALL}"
            print(f"    → {status} ({result['confidence']*100:.1f}% confidence)\n")
        
        # Save results if output file specified
        if output_file:
            import json
            with open(output_file, 'w') as f:
                json.dump(results, f, indent=2)
            print(f"\n{Fore.GREEN}Results saved to {output_file}{Style.RESET_ALL}")
        
        # Summary
        phishing_count = sum(1 for r in results if r['prediction'] == 'PHISHING')
        legitimate_count = len(results) - phishing_count
        
        print("\n" + "="*60)
        print(f"{Fore.CYAN}BATCH DETECTION SUMMARY{Style.RESET_ALL}")
        print("="*60)
        print(f"Total URLs: {len(results)}")
        print(f"Phishing:   {Fore.RED}{phishing_count}{Style.RESET_ALL}")
        print(f"Legitimate: {Fore.GREEN}{legitimate_count}{Style.RESET_ALL}")
        print("="*60)
        
    except FileNotFoundError as e:
        print(f"\n{Fore.RED}Error: File not found - {str(e)}{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Fore.RED}Error: {str(e)}{Style.RESET_ALL}")
        sys.exit(1)


def interactive_mode(model_path='phishing_model.pkl'):
    """Interactive mode for continuous URL checking"""
    try:
        # Load model
        detector = PhishingDetector()
        detector.load_model(model_path)
        
        print(f"\n{Fore.GREEN}Model loaded successfully!{Style.RESET_ALL}")
        print(f"{Fore.CYAN}Interactive Mode - Type 'quit' or 'exit' to stop{Style.RESET_ALL}\n")
        
        while True:
            try:
                url = input(f"{Fore.YELLOW}Enter URL to check: {Style.RESET_ALL}").strip()
                
                if url.lower() in ['quit', 'exit', 'q']:
                    print(f"\n{Fore.CYAN}Goodbye!{Style.RESET_ALL}")
                    break
                
                if not url:
                    continue
                
                result = detector.predict(url)
                print_result(result)
                print()
                
            except KeyboardInterrupt:
                print(f"\n\n{Fore.CYAN}Goodbye!{Style.RESET_ALL}")
                break
                
    except FileNotFoundError:
        print(f"\n{Fore.RED}Error: Model file '{model_path}' not found.{Style.RESET_ALL}")
        print(f"{Fore.YELLOW}Please train the model first using: python phishing_detector.py{Style.RESET_ALL}")
        sys.exit(1)
    except Exception as e:
        print(f"\n{Fore.RED}Error: {str(e)}{Style.RESET_ALL}")
        sys.exit(1)


def main():
    """Main function"""
    parser = argparse.ArgumentParser(
        description='Phishing Website Detector - ML-powered URL security scanner',
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  python detect.py -u http://suspicious-site.com
  python detect.py -u http://example.com -f
  python detect.py -b urls.txt -o results.json
  python detect.py -i
        """
    )
    
    parser.add_argument('-u', '--url', type=str, help='URL to check')
    parser.add_argument('-b', '--batch', type=str, help='File containing URLs (one per line)')
    parser.add_argument('-o', '--output', type=str, help='Output file for batch results (JSON)')
    parser.add_argument('-i', '--interactive', action='store_true', help='Interactive mode')
    parser.add_argument('-f', '--features', action='store_true', help='Show extracted features')
    parser.add_argument('-m', '--model', type=str, default='phishing_model.pkl', help='Model file path')
    parser.add_argument('--online', action='store_true', help='Check online features (slower)')
    
    args = parser.parse_args()
    
    print_banner()
    
    # Interactive mode
    if args.interactive:
        interactive_mode(args.model)
    
    # Batch mode
    elif args.batch:
        batch_detect(args.batch, args.model, args.output)
    
    # Single URL mode
    elif args.url:
        detect_url(args.url, args.model, args.features, args.online)
    
    # No arguments - show help
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
