# SpamGuard Android prototype

This app is a consent-based Android SMS prototype. It requests SMS and notification permissions, analyzes incoming SMS with an on-device keyword classifier, and shows a notification for likely spam.

The current classifier is a lightweight prototype, not the trained notebook model. It is intentionally non-destructive: it does not delete or block SMS messages automatically. Blocking or quarantining messages reliably requires the app to become the user's selected default SMS app and to implement Android's full SMS provider integration.

## Streamlit SMS/email input interface

Install the interface dependencies and run:

```powershell
python -m pip install -r app/requirements.txt
streamlit run app/streamlit_app.py
```

The notebook must first save `models/sms_spam_pipeline.joblib`.

The current interface loads the SMS-trained binary model. Its Email option does not yet provide reliable email-specific or phishing detection.

The Streamlit interface now collects channel, sender, subject, message body,
attachment indicator, and displays URL/suspicious-term indicators. These
additional fields are currently visible for analysis and risk explanation;
they are not yet all used as trained model features.

## Build

Open the project in Android Studio, allow Gradle sync, and run the `app` module on an Android device or emulator.
