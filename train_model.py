"""
Train Phishing Detection Model
Script to train the model with custom datasets
"""

from phishing_detector import PhishingDetector
from dataset_handler import load_and_prepare_data, create_phishing_dataset
import pandas as pd
import argparse


def train_model(dataset_path=None, model_output='phishing_model.pkl', model_type='random_forest'):
    """
    Train the phishing detection model
    
    Args:
        dataset_path (str): Path to dataset CSV file
        model_output (str): Output path for trained model
        model_type (str): 'random_forest' or 'gradient_boosting'
    """
    print("="*60)
    print("TRAINING PHISHING DETECTION MODEL")
    print("="*60)
    
    # Load and prepare data
    X_train, X_test, y_train, y_test = load_and_prepare_data(dataset_path)
    
    # Combine for full training
    X = pd.concat([X_train, X_test])
    y = pd.concat([y_train, y_test])
    
    # Initialize and train
    detector = PhishingDetector()
    metrics = detector.train(X, y, model_type=model_type)
    
    # Save model
    detector.save_model(model_output)
    
    print("\n" + "="*60)
    print("TRAINING COMPLETE!")
    print("="*60)
    print(f"\nModel saved to: {model_output}")
    print(f"Test Accuracy: {metrics['test_accuracy']*100:.2f}%")
    print("\nYou can now use the model with:")
    print(f"  python detect.py -u <URL>")
    print(f"  python detect.py -i  (interactive mode)")
    
    return detector, metrics


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description='Train Phishing Detection Model')
    parser.add_argument('-d', '--dataset', type=str, help='Path to dataset CSV file')
    parser.add_argument('-o', '--output', type=str, default='phishing_model.pkl', help='Output model file')
    parser.add_argument('-m', '--model', type=str, default='random_forest', 
                       choices=['random_forest', 'gradient_boosting'],
                       help='Model type to train')
    
    args = parser.parse_args()
    
    train_model(args.dataset, args.output, args.model)
