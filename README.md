# PhishShield AI (HCI Lab Project)
    pip install -r requirements.txt
    python app.py        # open http://127.0.0.1:5000 and sign up
Model: phishing_model.pkl (retrain with: python train_model.py). Detection: detector.py.

## Design (v2)
Dark glass design from the original project, rebuilt: light/dark switch, donut gauge,
password strength meter, example links, custom confirm and details dialogs, history
search/filter/sort, PDF report per scan (reportlab), phone layout, reduced-motion support.
Run `python train_model.py` once if the model file does not load on your Python version.


## v3 additions
- **Dashboard** (landing page after login): total scans, Safe/Suspicious/Phishing counts, result-mix donut, last-7-days bars, recent scans, daily safety tip.
- **Paste a message**: paste an email/SMS; links are found automatically and up to 5 are checked at once. Message text is not saved, only the links.
- **Account**: change password, export history as CSV, delete account (asks for password and confirmation).
- Times are shown in the user's local time zone.
