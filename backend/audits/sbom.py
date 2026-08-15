import os
import subprocess
import sys
from pathlib import Path
from utils.path_utils import get_sbom_data_dir, get_sbom_reports_dir, get_sunshine_script_path

def generate_sbom_html(input_dir, output_dir, sunshine_script_path):
    """
    Generate HTML SBOM reports from JSON files using the sunshine.py script
    
    Args:
        input_dir: Directory containing JSON SBOM files
        output_dir: Directory to save HTML reports
        sunshine_script_path: Path to the sunshine.py script
    """
    input_path = Path(input_dir)
    output_path = Path(output_dir)
    
    # Create output directory if it doesn't exist
    output_path.mkdir(parents=True, exist_ok=True)
    
    generated_reports = []
    
    for json_file in input_path.glob("*.json"):
        output_file = output_path / (json_file.stem + ".html")
        
        cmd = [
            "python3",
            "-u",
            str(sunshine_script_path),
            "-i", str(json_file),
            "-o", str(output_file)
        ]
        
        print(f"Generating SBOM report for: {json_file.name}")
        try:
            subprocess.run(cmd, check=True)
            print(f"✅ Report generated: {output_file.name}")
            generated_reports.append({
                'repo_name': json_file.stem,
                'json_file': str(json_file),
                'html_file': str(output_file)
            })
        except subprocess.CalledProcessError as e:
            print(f"❌ Error generating report for {json_file.name}: {e}")
    
    return generated_reports

if __name__ == "__main__":
    # Default paths - can be overridden by command line arguments
    default_input_dir = get_sbom_data_dir()
    default_output_dir = get_sbom_reports_dir()
    default_sunshine_script = get_sunshine_script_path()
    
    # Use command line arguments if provided
    if len(sys.argv) > 1:
        default_input_dir = Path(sys.argv[1])
    if len(sys.argv) > 2:
        default_output_dir = Path(sys.argv[2])
    if len(sys.argv) > 3:
        default_sunshine_script = Path(sys.argv[3])
    
    generate_sbom_html(default_input_dir, default_output_dir, default_sunshine_script)

