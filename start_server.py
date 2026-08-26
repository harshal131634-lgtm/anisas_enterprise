import sys
import os
os.chdir(r"C:\Users\harshal Patel\OneDrive\Desktop\Cybersecurity\ANISAS_Enterprise_Platform\ai-service")
sys.path.insert(0, r"C:\Users\harshal Patel\OneDrive\Desktop\Cybersecurity\ANISAS_Enterprise_Platform\ai-service")
import uvicorn
import main
uvicorn.run(main.app, host="0.0.0.0", port=9000)
