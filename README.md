# Detecting the Undetectable: A Machine Learning Approach to Phishing

![Python](https://img.shields.io/badge/Python-3.12-blue)
![Machine Learning](https://img.shields.io/badge/Machine%20Learning-Random%20Forest-green)
![Flask](https://img.shields.io/badge/Deployment-Flask-black)
![Accuracy](https://img.shields.io/badge/Test%20Accuracy-96.19%25-brightgreen)
![Features](https://img.shields.io/badge/Model%20Features-76-orange)
![Platform](https://img.shields.io/badge/Platform-Windows-blue)

## 1. Project Overview

Phishing is a cybersecurity threat in which attackers create deceptive websites to steal sensitive information, including login credentials, financial details and personal data.

This project presents an end-to-end machine learning-based phishing website detection system that analyzes website characteristics and classifies websites as legitimate or potentially phishing.

The system combines machine learning, dynamic feature extraction, external domain intelligence, secure network communication and a Flask-based web application.

Unlike a static dataset prediction system, this application supports dynamic scanning of compatible public website URLs through a local web interface.

The project was developed as part of a Data Science Integrated Internship.

---

## 2. Business Problem

Traditional phishing detection approaches often depend on manually maintained blacklists and predefined security rules. These approaches may struggle to identify newly created or previously unknown phishing websites.

The objective of this project is to develop a machine learning-based system capable of identifying suspicious website characteristics and supporting phishing risk assessment.

### Business Objectives

- Identify potentially phishing websites.
- Support early identification of suspicious URLs.
- Reduce dependence on static URL blacklists.
- Provide an accessible website scanning interface.
- Support automated cybersecurity risk assessment.
- Handle invalid inputs and unavailable websites safely.

---

## 3. Project Highlights

| Component | Result |
|---|---|
| Dataset size | 11,430 records |
| Legitimate websites | 5,715 |
| Phishing websites | 5,715 |
| Final model | Random Forest Classifier |
| Final model features | 76 |
| Training samples | 9,144 |
| Testing samples | 2,286 |
| Test accuracy | 96.19% |
| ROC-AUC | 0.9927 |
| Deployment | Flask web application |
| Scanning mode | Dynamic local scanning |
| Regression test scripts | 47/47 passed |
| Final integration test suites | 4/4 passed |

---

## 4. Key Features

### Machine Learning

- Binary website classification.
- Exploratory data analysis.
- Data preprocessing and feature engineering.
- Feature importance analysis.
- Multiple machine learning model comparison.
- Hyperparameter tuning.
- Model performance evaluation.
- SHAP-based explainability during model development.

### Dynamic Website Scanning

- User-provided website URL input.
- Automatic URL normalization.
- Dynamic website feature extraction.
- Domain registration information using RDAP.
- DNS-based domain analysis.
- PageRank-based external intelligence.
- Real-time classification for supported websites.
- Legitimate and phishing probability scores.
- Feature extraction and prediction timing.

### Security and Reliability

- Strict URL validation.
- Private and loopback IP address restrictions.
- Server-Side Request Forgery (SSRF) mitigation.
- DNS resolution validation.
- Secure redirect handling.
- TLS certificate verification.
- HTTP response validation.
- Response size restrictions.
- Subprocess timeout protection.
- Windows Job Object process containment.
- Strict feature and model output validation.
- Controlled error handling.
- Environment-based API credential management.

---

## 5. Technology Stack

| Category | Technologies |
|---|---|
| Programming Language | Python |
| Data Analysis | NumPy, Pandas |
| Data Visualization | Matplotlib, Seaborn |
| Machine Learning | Scikit-learn |
| Model Explainability | SHAP |
| Backend | Flask |
| Frontend | HTML, CSS, JavaScript |
| Website Parsing | Beautiful Soup |
| Network Communication | urllib3 |
| Domain Intelligence | RDAP, DNS, OpenPageRank |
| Security | IP validation, TLS, Windows Job Objects |
| Development Tools | VS Code, Jupyter Notebook |
| Version Control | Git, GitHub |

---

## 6. Dataset Description

The project uses a balanced phishing website classification dataset containing 11,430 website records.

### Target Variable

| Value | Classification |
|---|---|
| 0 | Legitimate |
| 1 | Phishing |

### Dataset Distribution

| Category | Records | Percentage |
|---|---:|---:|
| Legitimate | 5,715 | 50% |
| Phishing | 5,715 | 50% |
| Total | 11,430 | 100% |

The dataset contains website characteristics related to:

- URL structure.
- Domain characteristics.
- Special characters.
- Hyperlinks.
- Website content.
- Redirection behavior.
- Domain registration information.
- External website intelligence.

The original dataset and processed training files are maintained locally pending publication and licensing review.

---

## 7. End-to-End Project Workflow

```mermaid
flowchart TD
    A[Business Problem Understanding] --> B[Dataset Collection]
    B --> C[Data Cleaning]
    C --> D[Exploratory Data Analysis]
    D --> E[Feature Engineering]
    E --> F[Data Preprocessing]
    F --> G[Train and Test Split]
    G --> H[Model Development]
    H --> I[Model Comparison]
    I --> J[Hyperparameter Tuning]
    J --> K[Final Model Evaluation]
    K --> L[Model Explainability]
    L --> M[Flask Deployment]
    M --> N[Dynamic Feature Extraction]
    N --> O[Security Implementation]
    O --> P[System Testing and Validation]
    P --> Q[Final Application]
```

---

## 8. Data Cleaning and Preprocessing

The following preprocessing activities were performed:

- Missing value analysis.
- Duplicate record analysis.
- Constant feature removal.
- Target variable encoding.
- Feature distribution analysis.
- Correlation analysis.
- Feature scaling experiments.
- Stratified dataset splitting.
- Feature compatibility analysis.
- Feature selection for deployment.

### Data Quality Results

| Parameter | Result |
|---|---|
| Total records | 11,430 |
| Missing values | 0 |
| Duplicate records | 0 |
| Target distribution | Balanced |

### Dataset Splitting

An 80:20 stratified train-test split was used.

| Dataset | Records |
|---|---:|
| Training set | 9,144 |
| Testing set | 2,286 |
| Total | 11,430 |

The training portion was further divided into training and validation subsets during model selection.

---

## 9. Exploratory Data Analysis

Exploratory data analysis was performed to understand the relationships between website characteristics and phishing behavior.

### Analysis Performed

- Target class distribution.
- Statistical feature summaries.
- Feature distribution visualization.
- Correlation heatmaps.
- Feature-to-target correlation analysis.
- Outlier analysis.
- Feature importance analysis.
- Comparison of legitimate and phishing website characteristics.

### Key Findings

- URL length and special character patterns provide useful classification information.
- Hyperlink characteristics contribute to phishing detection.
- Domain registration information provides additional website context.
- External website intelligence can improve classification.
- Individual website characteristics are not sufficient to establish whether a website is phishing.

The final classification therefore combines multiple website features rather than relying on a single indicator.

---

## 10. Feature Engineering and Selection

Feature engineering and selection were performed to improve model compatibility with dynamic website scanning.

The initial model used 81 features.

During deployment development, features that could not be reliably reproduced by the implemented live extraction pipeline were removed.

| Model Development Stage | Features |
|---|---:|
| Initial model | 81 |
| First deployment candidate | 79 |
| Refined deployment candidate | 77 |
| Final deployment model | 76 |

### Removed Features

- google_index
- web_traffic
- ratio_extRedirection
- ratio_extErrors
- random_domain

The final deployment model uses 76 features in a predefined order.

The application validates the extracted feature names, feature count, numeric values and feature ordering before performing model inference.

---

## 11. Machine Learning Model Development

Multiple supervised machine learning algorithms were evaluated.

### Initial Model Comparison

The following results were obtained during the original 81-feature validation experiments.

| Model | Accuracy | Precision | Recall | F1 Score | ROC-AUC |
|---|---:|---:|---:|---:|---:|
| Logistic Regression | 94.37% | 94.41% | 94.31% | 94.36% | 0.9867 |
| Decision Tree | 93.38% | 92.96% | 93.87% | 93.41% | 0.9338 |
| Random Forest | 96.28% | 95.98% | 96.61% | 96.29% | 0.9936 |
| Tuned Random Forest | 96.12% | 96.37% | 95.84% | 96.11% | 0.9937 |

Random Forest was selected for continued development based on its strong classification performance and suitability for the project.

The model was subsequently refined and retrained using 76 deployment-compatible features.

---

## 12. Final Model Configuration

The final Random Forest model uses the following hyperparameters.

| Hyperparameter | Value |
|---|---|
| n_estimators | 200 |
| max_depth | 20 |
| min_samples_split | 5 |
| min_samples_leaf | 1 |
| max_features | log2 |
| bootstrap | True |
| random_state | 42 |
| n_jobs | -1 |

The trained model and feature metadata are stored separately to support consistent inference.

---

## 13. Final Model Performance

The final 76-feature Random Forest model was evaluated on 2,286 test records.

| Evaluation Metric | Result |
|---|---:|
| Accuracy | 96.19% |
| Precision | 96.15% |
| Recall | 96.24% |
| F1 Score | 96.20% |
| ROC-AUC | 0.9927 |
| Correct predictions | 2,199 |
| Incorrect predictions | 87 |

### Confusion Matrix

| Actual / Predicted | Legitimate | Phishing |
|---|---:|---:|
| Legitimate | 1,099 | 44 |
| Phishing | 43 | 1,100 |

### Interpretation

- True Negatives: 1,099
- False Positives: 44
- False Negatives: 43
- True Positives: 1,100

The model demonstrates strong classification performance on the offline test dataset.

The reported metrics do not represent guaranteed detection accuracy on previously unseen live websites. The test partition was reused during deployment feature refinement and is not a completely independent final benchmark.

---

## 14. Model Explainability

SHAP (SHapley Additive exPlanations) was used during the original model development stage to investigate feature contributions and improve model interpretability.

The explainability analysis included:

- Global feature importance.
- SHAP summary plots.
- SHAP feature importance bar charts.
- Analysis of positive and negative feature contributions.
- Interpretation of important phishing indicators.

The original SHAP analysis was performed on the 81-feature model. It should not be interpreted as a separate explainability evaluation of the final 76-feature deployment model.

---

## 15. System Architecture

```mermaid
flowchart TD
    A[User Enters Website URL] --> B[Flask Scan API]
    B --> C[URL Normalization and Validation]
    C --> D{Valid URL?}
    D -->|No| E[Controlled Error Response]
    D -->|Yes| F[Extraction Controller]
    F --> G[Bounded Subprocess]
    G --> H[Feature Extraction Worker]
    H --> I[Secure Website Request]
    H --> J[RDAP Domain Intelligence]
    H --> K[DNS Analysis]
    H --> L[PageRank Intelligence]
    I --> M[Feature Construction]
    J --> M
    K --> M
    L --> M
    M --> N{Valid 76 Features?}
    N -->|No| E
    N -->|Yes| O[Random Forest Model]
    O --> P[Prediction Validation]
    P --> Q[Classification and Probability Scores]
    Q --> R[Web Application Results]
```

---

## 16. Dynamic Feature Extraction

The application extracts website characteristics through a controlled feature extraction pipeline.

### Extraction Categories

- URL-based features.
- Statistical URL features.
- Hyperlink-based features.
- Website content features.
- Media-related features.
- Interaction-related features.
- Domain-related features.
- DNS-based features.
- RDAP registration features.
- PageRank-based features.

The extraction worker runs in a bounded subprocess to reduce the impact of excessive execution time, malformed output and worker failures.

If the required features cannot be extracted or validated, the application returns a controlled error rather than generating an unreliable prediction.

---

## 17. Security Implementation

Security was incorporated into the website scanning pipeline to reduce risks associated with processing user-provided URLs.

| Security Mechanism | Purpose |
|---|---|
| URL normalization | Standardize website URLs |
| Protocol restrictions | Allow supported HTTP and HTTPS URLs |
| IP address validation | Restrict private and special-use IP addresses |
| DNS validation | Validate resolved network addresses |
| IP-pinned website connections | Reduce DNS rebinding risks |
| Redirect validation | Validate redirect destinations |
| Redirect limits | Prevent excessive redirect chains |
| TLS verification | Verify HTTPS server identity |
| Response size limits | Restrict excessive response data |
| Content-type validation | Reject unsupported response formats |
| Response encoding validation | Reject unsupported encodings |
| Request timeouts | Limit network waiting time |
| Subprocess timeouts | Limit feature extraction execution |
| Output size restrictions | Limit worker output |
| UTF-8 validation | Reject malformed worker output |
| Windows Job Objects | Contain worker process descendants |
| JSON validation | Reject malformed worker responses |
| Feature validation | Enforce the model input schema |
| Prediction validation | Reject invalid model outputs |
| Credential protection | Store API keys in environment configuration |
| Controlled error handling | Prevent misleading predictions after failures |

These mechanisms provide defensive controls for a local prototype. They do not constitute a complete security sandbox or guarantee protection against every attack.

---

## 18. System Testing and Validation

The project underwent frontend testing, backend regression testing, security validation and final integration testing.

### Frontend Validation

| Test Category | Passed | Total |
|---|---:|---:|
| Invalid URL handling | 11 | 11 |
| Loading and error handling | 7 | 7 |
| Dynamic URL normalization | 8 | 8 |
| Total | 26 | 26 |

### Backend Regression Testing

| Regression Category | Passed Scripts | Total Scripts |
|---|---:|---:|
| Network protection | 10 | 10 |
| External feature protection | 18 | 18 |
| Subprocess protection | 8 | 8 |
| Backend integration | 11 | 11 |
| Total | 47 | 47 |

### Final Integration Testing

| Integration Test | Result |
|---|---|
| Final pipeline integration | 8/8 categories passed |
| Final security integration | 7/7 categories passed |
| Live Flask integration | 23/23 checks passed |
| Real worker-controller integration | 24/24 checks passed |

The testing process covered both mocked failure scenarios and selected live website integration scenarios.

Passing these tests demonstrates successful execution of the tested scenarios, rather than proof of complete system security.

---

## 19. Web Application

The Flask-based web interface allows users to enter a supported public website URL and request a phishing risk assessment.

### Application Output

- Normalized website URL.
- Website classification.
- Legitimate probability score.
- Phishing probability score.
- Number of extracted features.
- Feature extraction time.
- Model prediction time.
- Total processing time.
- Controlled error messages.
- Prediction limitations and safety notice.

The application runs locally and does not require a publicly hosted server.

---

## 20. Live Website Validation

Selected public websites were used to verify dynamic URL normalization, website feature extraction and model inference.

Examples include:

- Google
- GitHub
- Wikipedia
- Python.org
- Example.com
- ChatGPT
- Amazon India
- ISRO

These checks demonstrate that the application can process selected supported public websites.

They are integration demonstrations and should not be considered a statistically representative live phishing detection benchmark.

---

## 21. Repository Structure

The intended public repository structure is:

```text
Phishing-Website-Detection/
│
├── README.md
├── .gitignore
│
└── DEPLOYMENT/
    ├── .env.example
    ├── .gitignore
    ├── requirements.txt
    │
    ├── app.py
    ├── feature_extraction.py
    ├── url_features.py
    ├── external_features.py
    ├── extraction_controller.py
    ├── extraction_worker.py
    │
    ├── url_validation.py
    ├── secure_requests.py
    ├── bounded_subprocess.py
    ├── windows_job.py
    ├── worker_bootstrap.py
    │
    ├── rdap_authorization.py
    ├── rdap_client.py
    ├── rdap_features.py
    ├── rdap_registry.py
    ├── pagerank_validation.py
    │
    ├── iana_rdap_dns.json
    ├── allbrands.txt
    │
    ├── phishing_rf_76_model.pkl
    ├── phishing_rf_76_features.pkl
    │
    └── templates/
        └── index.html
```

Selected testing scripts may also be included following publication review.

Development backups, confidential credentials, private internship documents and unreviewed datasets are excluded from the public repository.

---

## 22. Installation and Setup

### Prerequisites

- Windows operating system.
- Python 3.12.
- Git.
- Internet connection.
- Valid OpenPageRank API credentials.

The current subprocess containment implementation uses Windows-specific Job Objects.

### Step 1: Clone the Repository

Clone this repository using the URL provided by GitHub and open the downloaded project folder.

### Step 2: Navigate to the Deployment Folder

```powershell
cd DEPLOYMENT
```

### Step 3: Create a Virtual Environment

```powershell
python -m venv .venv
```

### Step 4: Activate the Virtual Environment

```powershell
.\.venv\Scripts\Activate.ps1
```

### Step 5: Install Required Dependencies

```powershell
python -m pip install -r requirements.txt
```

### Step 6: Configure Environment Variables

Create a local environment configuration file.

```powershell
Copy-Item .env.example .env
```

Open the newly created `.env` file and configure your own OpenPageRank API key.

```env
OPR_API_KEY=your_api_key_here
```

Never commit or publicly share your actual `.env` file.

### Step 7: Run the Flask Application

```powershell
python app.py
```

### Step 8: Open the Application

Open the following address in your browser:

http://127.0.0.1:5000

Enter a supported public website URL and initiate a scan.

The installation instructions describe the intended setup process. A clean-environment installation verification is required before claiming full reproducibility.

---

## 23. API Endpoints

| Endpoint | Method | Purpose |
|---|---|---|
| / | GET | Display the web application |
| /scan | POST | Extract website features and perform classification |
| /predict | POST | Perform prediction using validated feature input |

### Example Scan Request

```json
{
    "url": "https://example.com"
}
```

### Prediction Classes

| Prediction | Meaning |
|---|---|
| 0 | Legitimate |
| 1 | Phishing |

The application returns a controlled error when URL validation, feature extraction or model inference cannot be completed successfully.

---

## 24. Project Challenges and Solutions

| Challenge | Implemented Solution |
|---|---|
| Dataset feature compatibility | Refined the deployment model to 76 features |
| Unavailable website information | Controlled extraction failure handling |
| Restricted or unsafe URLs | Strict URL and IP validation |
| DNS-related risks | DNS response validation and IP-pinned website connections |
| Excessive redirect chains | Redirect restrictions |
| Large website responses | Response size limitations |
| Slow feature extraction | Bounded subprocess execution |
| Worker process failures | Controlled subprocess cleanup |
| Invalid model inputs | Strict feature schema validation |
| Invalid model predictions | Prediction and probability validation |
| API credential exposure | Environment variables and Git exclusions |
| Application reliability | Regression and integration testing |

---

## 25. Business Impact

The project demonstrates how machine learning can support cybersecurity applications by providing automated website risk assessment.

Potential applications include:

- Cybersecurity awareness tools.
- Suspicious URL screening.
- Educational phishing detection systems.
- Preliminary website risk assessment.
- Security analyst decision support.
- Research into automated phishing detection.

The system is intended as a supporting assessment tool rather than a replacement for professional cybersecurity services.

---

## 26. Project Limitations

- Offline model accuracy does not guarantee live website detection accuracy.
- Live feature distributions may differ from the original training dataset.
- Some dynamically extracted features may have different semantics from the original dataset features.
- Some websites restrict automated access.
- External intelligence services may be unavailable.
- PageRank extraction depends on valid API credentials.
- RDAP support is limited to reviewed and authorized registry endpoints.
- Strict security validation may reject some legitimate websites.
- The system does not guarantee successful scanning of every public URL.
- Prediction probabilities have not been independently calibrated.
- The current subprocess containment implementation is Windows-specific.
- The application is a local research and internship prototype, not a production-ready public scanning service.

Users should not treat a legitimate classification as proof that a website is safe.

---

## 27. Future Enhancements

- Expand support for additional domain registries.
- Improve live feature compatibility.
- Evaluate the model on a fresh independent dataset.
- Conduct representative live phishing detection evaluation in a controlled environment.
- Introduce calibrated probability estimates.
- Extend explainability analysis to the final deployment model.
- Implement cross-platform subprocess containment.
- Introduce container-based isolation.
- Add automated continuous integration testing.
- Improve application monitoring and logging.
- Develop browser extension integration.
- Explore advanced machine learning and deep learning approaches.

---

## 28. Skills Demonstrated

This project demonstrates practical experience in:

- Python programming.
- Data analysis.
- Exploratory data analysis.
- Data preprocessing.
- Feature engineering.
- Machine learning.
- Classification model evaluation.
- Hyperparameter tuning.
- Model explainability.
- Flask API development.
- Frontend development.
- Dynamic website feature extraction.
- Secure network programming.
- Subprocess management.
- Software testing.
- Security validation.
- Technical documentation.
- Git and GitHub.

---

## 29. Author

**Bhavesh Tawde**

Bachelor of Engineering in Artificial Intelligence and Data Science

Datta Meghe College of Engineering, Airoli

Expected Graduation: 2028

Interests:

- Data Analytics
- Data Science
- Machine Learning
- Artificial Intelligence
- Applied Cybersecurity

---

## 30. Acknowledgements

This project was developed as part of a Data Science Integrated Internship.

Acknowledgements are extended to the developers and maintainers of the open-source libraries, machine learning frameworks and external domain intelligence services used throughout the project.

Dataset and third-party resource attribution and redistribution permissions should be verified before public distribution.

---

## 31. Disclaimer

This project is developed for educational, research and internship purposes.

The system provides machine learning-based website risk assessments and does not guarantee that a website is safe or malicious.

The application should not be used as the sole basis for cybersecurity decisions.

Only scan websites that you are authorized to access and comply with applicable laws, website terms and external service usage policies.

---

**From Data Analysis to Machine Learning, Secure Deployment and End-to-End System Validation.**