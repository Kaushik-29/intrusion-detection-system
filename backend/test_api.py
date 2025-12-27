"""
Test the backend API directly
"""
import requests
import os

# Test file path
test_file = 'test1.pcapng'

if os.path.exists(test_file):
    print(f"Uploading {test_file} to backend...")
    
    with open(test_file, 'rb') as f:
        files = {'file': f}
        response = requests.post('http://localhost:5000/api/analyze', files=files)
    
    print(f"Status code: {response.status_code}")
    print(f"Response JSON:")
    result = response.json()
    for key, value in result.items():
        if key == 'flows':
            print(f"  {key}: {len(value)} flows")
        else:
            print(f"  {key}: {value}")
else:
    print(f"{test_file} not found")
