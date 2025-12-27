
# System Workflow Architecture

This diagram illustrates the end-to-end workflow of the Intrusion Detection System, from the user interface to the machine learning backend.

```mermaid
graph TD
    subgraph Frontend (React + Vite)
        A[User Interface] -->|1. Upload .pcap file| B(FileUpload Component);
        B -->|2. POST /api/analyze| C{Backend API};
    end

    subgraph Backend (Python + Flask)
        C -->|3. Receives file| D[Flask Server];
        D -->|4. Parse .pcap| E[Scapy];
        E -->|5. Extract Features| F[Pandas DataFrame];
        F -->|6. Scale Features| G[StandardScaler];
        G -->|7. Predict| H(Custom RandomForest Model);
        H -->|8. Generate Results| I[JSON Response];
        I -->|9. Send Response| C;
    end

    subgraph Frontend (React + Vite)
        C -->|10. Receives JSON| J(State Management);
        J -->|11. Update UI| K[FlowTable & SummaryCards];
    end

    style A fill:#f9f,stroke:#333,stroke-width:2px
    style K fill:#f9f,stroke:#333,stroke-width:2px
```
