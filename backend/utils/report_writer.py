import csv
import tempfile
from typing import List, Dict

def save_audit_report(data: List[Dict], filename: str) -> str:
    """
    Deprecated: Reports are now saved to database only.
    This function is kept for backward compatibility but does nothing.
    """
    return f"Database storage: {filename}"

def save_audit_report_csv(data: List[Dict], filename: str) -> str:
    """
    Generate CSV file in temporary location for download.
    """
    import csv
    import tempfile
    
    if not data:
        raise ValueError("No data to export")
    
    # Create temporary file
    temp_file = tempfile.NamedTemporaryFile(mode='w', suffix='.csv', delete=False, encoding='utf-8')
    
    try:
        # Get headers from first row
        headers = data[0].keys()
        
        writer = csv.DictWriter(temp_file, fieldnames=headers)
        writer.writeheader()
        writer.writerows(data)
        
        temp_file.close()
        return temp_file.name
        
    except Exception as e:
        temp_file.close()
        raise Exception(f"Failed to create CSV: {str(e)}")
