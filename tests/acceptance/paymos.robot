*** Settings ***
Library           Collections
Library           OperatingSystem
Library           PaymosLibrary
Library           ${CURDIR}/mock_server_library.py
Suite Setup       Setup Mock Paymos Environment
Suite Teardown    Teardown Mock Paymos Environment

*** Variables ***
${BASE_URL}       ${EMPTY}

*** Keywords ***
Setup Mock Paymos Environment
    ${url}=    Start Mock Paymos Server
    Set Suite Variable    ${BASE_URL}    ${url}

Teardown Mock Paymos Environment
    Stop Mock Paymos Server

*** Test Cases ***
Unsigned Server Time Works Without Credentials
    Configure Paymos    base_url=${BASE_URL}    allow_loopback_http=True    max_retries=0
    ${time_resp}=    Get Paymos Server Time
    Should Be Equal As Integers    ${time_resp}[server_time]    1700000000
    ${last_headers}=    Get Last Mock Request Headers
    Dictionary Should Not Contain Key    ${last_headers}    authorization
    Dictionary Should Not Contain Key    ${last_headers}    x-request-timestamp

Invoice Lifecycle Payment Channel Refund And Sandbox Simulation
    Set Environment Variable    PAYMOS_API_KEY    pk_test_rf_suite
    Set Environment Variable    PAYMOS_API_SECRET    sk_test_rf_suite
    ${cfg}=    Configure Paymos    base_url=${BASE_URL}    allow_loopback_http=True    max_retries=0
    Should Be Equal    ${cfg}[key_type]    payment
    Should Be Equal    ${cfg}[environment]    test
    Should Be Equal    ${cfg}[masked_api_key]    pk_test_****

    ${inv}=    Create Paymos Invoice
    ...    project_id=prj_rf
    ...    amount=47.00
    ...    currency=USD
    ...    external_order_id=order-rf-1
    ...    customer_fee_percent=25
    Should Be Equal    ${inv}[invoice_id]    inv_rf_001
    ${checked_url}=    Validate Paymos Checkout Url    ${inv}[payment_url]
    Should Be Equal    ${checked_url}    https://checkout.paymos.io/invoice/inv_rf_001

    ${fetched}=    Get Paymos Invoice    inv_rf_001
    Should Be Equal    ${fetched}[invoice_id]    inv_rf_001

    ${listed}=    List Paymos Invoices    project_id=prj_rf    limit=25    status=paid
    Length Should Be    ${listed}[items]    1

    ${sim}=    Simulate Paymos Sandbox Payment    inv_rf_001    stage=paid
    Should Be Equal    ${sim}[status]    paid

    ${ref}=    Create Paymos Refund    inv_rf_001    full    refund-rf-1
    Should Be Equal    ${ref}[type]    refund

    ${cancelled}=    Cancel Paymos Invoice    inv_rf_001    Automated QA cleanup
    Should Be Equal    ${cancelled}[status]    cancelled
    Should Be Equal    ${cancelled}[reason]    Automated QA cleanup

    ${ch}=    Create Paymos Payment Channel    prj_rf    cust-rf-1
    Should Be Equal    ${ch}[id]    pch_rf_001
    ${expected_keys}=    Create List    external_id    project_id
    Lists Should Be Equal    ${ch}[keys]    ${expected_keys}

Payout Balances And Full Decimal Withdrawal With Payout Key
    Set Environment Variable    PAYMOS_API_KEY    rk_test_rf_payout
    Set Environment Variable    PAYMOS_API_SECRET    sk_test_rf_payout
    ${cfg}=    Configure Paymos    base_url=${BASE_URL}    allow_loopback_http=True    max_retries=0
    Should Be Equal    ${cfg}[key_type]    payout

    ${balances}=    Get Paymos Balances
    Length Should Be    ${balances}    1

    ${wdr}=    Create Paymos Withdrawal
    ...    destination_address=TXyz99887766
    ...    network=TRC20
    ...    currency=USDT
    ...    amount=10.123456
    ...    external_order_id=wdr-rf-1
    Should Be Equal    ${wdr}[amount]    10.123456
    Should Be Equal    ${wdr}[network]    TRC20

    Run Keyword And Expect Error    *deposit-only*
    ...    Create Paymos Withdrawal    addr1    NEAR    USDT    5.00    wdr-near-fail

Webhook Signing Rotation Verification And Redaction
    Set Environment Variable    PAYMOS_WEBHOOK_SECRET    whsec_rf_current#1
    Set Environment Variable    PAYMOS_WEBHOOK_PREVIOUS_SECRET    whsec_rf_prev!2
    Configure Paymos    base_url=${BASE_URL}    allow_loopback_http=True    max_retries=0

    ${payload}=    Set Variable    {"event_id":"evt_rf_1","event_type":"invoice.paid","version":1,"occurred_at":1700000000,"data":{"invoice_id":"inv_rf_001"}}
    ${sig_header}=    Sign Paymos Webhook    ${payload}    timestamp=1700000000
    &{headers}=    Create Dictionary    X-Webhook-Signature=${sig_header}
    ${event}=    Verify Paymos Webhook Signature
    ...    ${payload}
    ...    headers=${headers}
    ...    tolerance_seconds=300
    ...    now_seconds=1700000000
    Should Be Equal    ${event}[event_id]    evt_rf_1
    Should Be Equal    ${event}[event_type]    invoice.paid

    ${redacted}=    Redact Paymos Secrets    Authorization: HMAC-SHA256 pk_test_a:AbCdEf12== v1=8f62822925c2d12af1b822edcc1e9392ce064c20d003cbbc11f131485348005b
    Should Not Contain    ${redacted}    AbCdEf12
    Should Not Contain    ${redacted}    8f62822925c2d12a
    Should Contain    ${redacted}    [REDACTED]

    Run Keyword And Expect Error    *Checkout URL*
    ...    Validate Paymos Checkout Url    https://evil.example/invoice/inv_1

Redirect Refusal And Slowloris Monotonic Deadline Enforcement
    Set Environment Variable    PAYMOS_API_KEY    pk_test_rf_guard
    Set Environment Variable    PAYMOS_API_SECRET    sk_test_rf_guard
    Configure Paymos
    ...    base_url=${BASE_URL}
    ...    allow_loopback_http=True
    ...    timeout_seconds=0.25
    ...    max_retries=0

    Run Keyword And Expect Error    *Refused HTTP 302 redirect*
    ...    Get Paymos Invoice    inv_redirect

    Run Keyword And Expect Error    *timed out*
    ...    Get Paymos Invoice    inv_slowloris
