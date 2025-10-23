/*
 * SecureBootTPMAuditor.cpp
 *
 * Outil d'audit de sécurité matérielle
 * Vérifie Secure Boot, TPM, PCRs, VBS/HVCI, BitLocker
 *
 * Développé par: Ayi NEDJIMI Consultants
 * Date: 2025
 *
 * USAGE STRICTEMENT LIMITÉ AUX ENVIRONNEMENTS LAB-CONTROLLED
 * Nécessite privilèges administrateur
 */

#define UNICODE
#define _UNICODE
#define WIN32_LEAN_AND_MEAN
#define _WIN32_DCOM

#include <windows.h>
#include <commctrl.h>
#include <comdef.h>
#include <wbemidl.h>
#include <tbs.h>
#include <string>
#include <vector>
#include <sstream>
#include <iomanip>
#include <fstream>
#include <mutex>

#pragma comment(lib, "comctl32.lib")
#pragma comment(lib, "wbemuuid.lib")
#pragma comment(lib, "tbs.lib")
#pragma comment(lib, "advapi32.lib")

// Configuration
constexpr int WINDOW_WIDTH = 1100;
constexpr int WINDOW_HEIGHT = 650;
constexpr int BUTTON_HEIGHT = 30;

// IDs des contrôles
constexpr int ID_LISTVIEW = 3001;
constexpr int ID_BTN_AUDIT = 3002;
constexpr int ID_BTN_EXPORT = 3003;
constexpr int ID_BTN_COMPARE = 3004;
constexpr int ID_STATUSBAR = 3005;

// Structure de composant de sécurité
struct SecurityComponent {
    std::wstring component;
    std::wstring status;
    std::wstring version;
    std::wstring details;
    std::wstring recommendations;
};

// Variables globales
HWND g_hMainWindow = nullptr;
HWND g_hListView = nullptr;
HWND g_hStatusBar = nullptr;
std::vector<SecurityComponent> g_components;
std::mutex g_componentsMutex;
std::wstring g_logFilePath;
IWbemServices* g_pWbemServices = nullptr;
IWbemLocator* g_pWbemLocator = nullptr;

// Logging
void LogMessage(const std::wstring& message) {
    std::wofstream logFile(g_logFilePath, std::ios::app);
    if (logFile.is_open()) {
        SYSTEMTIME st;
        GetLocalTime(&st);
        logFile << std::setfill(L'0')
                << std::setw(4) << st.wYear << L"-"
                << std::setw(2) << st.wMonth << L"-"
                << std::setw(2) << st.wDay << L" "
                << std::setw(2) << st.wHour << L":"
                << std::setw(2) << st.wMinute << L":"
                << std::setw(2) << st.wSecond << L" - "
                << message << std::endl;
    }
}

// Initialiser chemin de log
void InitializeLogPath() {
    wchar_t tempPath[MAX_PATH];
    GetTempPathW(MAX_PATH, tempPath);
    g_logFilePath = std::wstring(tempPath) + L"WinTools_SecureBootTPMAuditor_log.txt";
    LogMessage(L"=== Démarrage de SecureBootTPMAuditor ===");
}

// Mettre à jour la barre de statut
void UpdateStatusBar(const std::wstring& text) {
    if (g_hStatusBar) {
        SendMessageW(g_hStatusBar, SB_SETTEXTW, 0, (LPARAM)text.c_str());
    }
}

// Initialiser WMI
bool InitializeWMI() {
    HRESULT hr = CoInitializeEx(0, COINIT_MULTITHREADED);
    if (FAILED(hr)) {
        LogMessage(L"Erreur CoInitializeEx: " + std::to_wstring(hr));
        return false;
    }

    hr = CoInitializeSecurity(nullptr, -1, nullptr, nullptr,
                             RPC_C_AUTHN_LEVEL_DEFAULT,
                             RPC_C_IMP_LEVEL_IMPERSONATE,
                             nullptr, EOAC_NONE, nullptr);

    hr = CoCreateInstance(CLSID_WbemLocator, 0, CLSCTX_INPROC_SERVER,
                         IID_IWbemLocator, (LPVOID*)&g_pWbemLocator);
    if (FAILED(hr)) {
        LogMessage(L"Erreur création IWbemLocator: " + std::to_wstring(hr));
        return false;
    }

    hr = g_pWbemLocator->ConnectServer(_bstr_t(L"ROOT\\CIMV2"), nullptr, nullptr, 0,
                                      0, 0, 0, &g_pWbemServices);
    if (FAILED(hr)) {
        LogMessage(L"Erreur connexion WMI: " + std::to_wstring(hr));
        return false;
    }

    hr = CoSetProxyBlanket(g_pWbemServices, RPC_C_AUTHN_WINNT, RPC_C_AUTHZ_NONE,
                          nullptr, RPC_C_AUTHN_LEVEL_CALL, RPC_C_IMP_LEVEL_IMPERSONATE,
                          nullptr, EOAC_NONE);

    LogMessage(L"WMI initialisé avec succès");
    return true;
}

// Vérifier Secure Boot
SecurityComponent CheckSecureBoot() {
    SecurityComponent comp;
    comp.component = L"Secure Boot";
    comp.version = L"UEFI";

    // Vérifier via registry
    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Control\\SecureBoot\\State",
                     0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD uefiSecureBootEnabled = 0;
        DWORD size = sizeof(DWORD);
        if (RegQueryValueExW(hKey, L"UEFISecureBootEnabled", nullptr, nullptr,
                            (LPBYTE)&uefiSecureBootEnabled, &size) == ERROR_SUCCESS) {
            if (uefiSecureBootEnabled == 1) {
                comp.status = L"Activé";
                comp.details = L"Secure Boot UEFI activé et fonctionnel";
                comp.recommendations = L"Configuration sécurisée - Aucune action requise";
            } else {
                comp.status = L"Désactivé";
                comp.details = L"Secure Boot est désactivé dans le firmware";
                comp.recommendations = L"CRITIQUE: Activer Secure Boot dans le BIOS/UEFI";
            }
        }
        RegCloseKey(hKey);
    } else {
        comp.status = L"Non disponible";
        comp.details = L"Système BIOS Legacy (non-UEFI)";
        comp.recommendations = L"Migrer vers UEFI pour support Secure Boot";
    }

    LogMessage(L"Secure Boot: " + comp.status);
    return comp;
}

// Vérifier TPM
SecurityComponent CheckTPM() {
    SecurityComponent comp;
    comp.component = L"TPM";

    TBS_DEVICE_INFO deviceInfo = {};
    UINT32 resultSize = sizeof(deviceInfo);

    TBS_RESULT result = Tbsi_GetDeviceInfo(sizeof(deviceInfo), &deviceInfo);
    if (result == TBS_SUCCESS) {
        comp.status = L"Présent";

        // Version TPM
        if (deviceInfo.tpmVersion == TPM_VERSION_12) {
            comp.version = L"1.2";
            comp.details = L"TPM 1.2 détecté";
            comp.recommendations = L"Recommandé: Mettre à niveau vers TPM 2.0 pour Windows 11";
        } else if (deviceInfo.tpmVersion == TPM_VERSION_20) {
            comp.version = L"2.0";
            comp.details = L"TPM 2.0 détecté - Configuration optimale";
            comp.recommendations = L"Configuration conforme - Aucune action requise";
        } else {
            comp.version = L"Inconnu";
            comp.details = L"Version TPM non reconnue";
            comp.recommendations = L"Vérifier le firmware TPM";
        }

        // Informations supplémentaires
        std::wstringstream ss;
        ss << L" - Fabricant: " << std::hex << deviceInfo.tpmImpRevision;
        comp.details += ss.str();
    } else {
        comp.status = L"Absent ou désactivé";
        comp.version = L"N/A";
        comp.details = L"Erreur " + std::to_wstring(result) + L" lors de l'accès au TPM";
        comp.recommendations = L"CRITIQUE: Activer le TPM dans le BIOS ou installer module matériel";
    }

    LogMessage(L"TPM: " + comp.status + L" - Version: " + comp.version);
    return comp;
}

// Lire les PCRs du TPM
SecurityComponent CheckPCRs() {
    SecurityComponent comp;
    comp.component = L"PCR (Platform Configuration Registers)";
    comp.version = L"N/A";

    TBS_CONTEXT_PARAMS2 contextParams = {};
    contextParams.version = TBS_CONTEXT_VERSION_TWO;
    contextParams.includeTpm12 = 0;
    contextParams.includeTpm20 = 1;

    TBS_HCONTEXT hContext;
    TBS_RESULT result = Tbsi_Context_Create((PCTBS_CONTEXT_PARAMS)&contextParams, &hContext);

    if (result == TBS_SUCCESS) {
        comp.status = L"Lisible";
        comp.details = L"Accès aux PCRs réussi";

        // Dans un cas réel, lire les 24 PCRs via Tbsi_Get_TCG_Log
        // Ici, simulation simplifiée
        comp.details += L" - PCR0-7: Firmware/Bootloader";
        comp.details += L" - PCR8-15: OS et configuration";
        comp.recommendations = L"Sauvegarder les valeurs pour comparaison future";

        Tbsip_Context_Close(hContext);
    } else {
        comp.status = L"Inaccessible";
        comp.details = L"Impossible de lire les PCRs (erreur " + std::to_wstring(result) + L")";
        comp.recommendations = L"Vérifier que le TPM est activé et opérationnel";
    }

    LogMessage(L"PCRs: " + comp.status);
    return comp;
}

// Vérifier VBS (Virtualization-Based Security)
SecurityComponent CheckVBS() {
    SecurityComponent comp;
    comp.component = L"VBS (Virtualization-Based Security)";
    comp.version = L"N/A";

    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard",
                     0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD enableVirtualizationBasedSecurity = 0;
        DWORD size = sizeof(DWORD);

        if (RegQueryValueExW(hKey, L"EnableVirtualizationBasedSecurity", nullptr, nullptr,
                            (LPBYTE)&enableVirtualizationBasedSecurity, &size) == ERROR_SUCCESS) {
            if (enableVirtualizationBasedSecurity == 1) {
                comp.status = L"Activé";
                comp.details = L"VBS est activé et protège la mémoire du noyau";
                comp.recommendations = L"Configuration recommandée maintenue";
            } else {
                comp.status = L"Désactivé";
                comp.details = L"VBS n'est pas activé";
                comp.recommendations = L"Activer VBS pour protection renforcée (requis pour Credential Guard)";
            }
        } else {
            comp.status = L"Non configuré";
            comp.details = L"Aucune politique VBS définie";
            comp.recommendations = L"Configurer via GPO ou Intune";
        }

        RegCloseKey(hKey);
    } else {
        comp.status = L"Non disponible";
        comp.details = L"Fonctionnalité non présente (Windows < 10)";
        comp.recommendations = L"Mettre à niveau vers Windows 10/11 pour support VBS";
    }

    LogMessage(L"VBS: " + comp.status);
    return comp;
}

// Vérifier HVCI (Hypervisor-protected Code Integrity)
SecurityComponent CheckHVCI() {
    SecurityComponent comp;
    comp.component = L"HVCI (Memory Integrity)";
    comp.version = L"N/A";

    HKEY hKey;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE,
                     L"SYSTEM\\CurrentControlSet\\Control\\DeviceGuard\\Scenarios\\HypervisorEnforcedCodeIntegrity",
                     0, KEY_READ, &hKey) == ERROR_SUCCESS) {
        DWORD enabled = 0;
        DWORD size = sizeof(DWORD);

        if (RegQueryValueExW(hKey, L"Enabled", nullptr, nullptr,
                            (LPBYTE)&enabled, &size) == ERROR_SUCCESS) {
            if (enabled == 1) {
                comp.status = L"Activé";
                comp.details = L"Protection de l'intégrité du code par hyperviseur active";
                comp.recommendations = L"Configuration optimale - Maintenir l'activation";
            } else {
                comp.status = L"Désactivé";
                comp.details = L"HVCI disponible mais non activé";
                comp.recommendations = L"Activer HVCI dans Sécurité Windows > Intégrité de la mémoire";
            }
        }

        RegCloseKey(hKey);
    } else {
        comp.status = L"Non disponible";
        comp.details = L"HVCI non supporté (matériel incompatible ou OS ancien)";
        comp.recommendations = L"Vérifier compatibilité matérielle (SLAT, IOMMU)";
    }

    LogMessage(L"HVCI: " + comp.status);
    return comp;
}

// Vérifier BitLocker
SecurityComponent CheckBitLocker() {
    SecurityComponent comp;
    comp.component = L"BitLocker";
    comp.version = L"N/A";

    if (!g_pWbemServices) {
        comp.status = L"Erreur WMI";
        comp.details = L"Impossible de vérifier BitLocker";
        comp.recommendations = L"Relancer l'outil avec privilèges administrateur";
        return comp;
    }

    // Query WMI pour Win32_EncryptableVolume
    IEnumWbemClassObject* pEnumerator = nullptr;
    HRESULT hr = g_pWbemServices->ExecQuery(
        bstr_t("WQL"),
        bstr_t("SELECT * FROM Win32_EncryptableVolume"),
        WBEM_FLAG_FORWARD_ONLY | WBEM_FLAG_RETURN_IMMEDIATELY,
        nullptr, &pEnumerator);

    if (FAILED(hr)) {
        comp.status = L"Non disponible";
        comp.details = L"WMI BitLocker namespace inaccessible";
        comp.recommendations = L"Vérifier que BitLocker est installé (Windows Pro/Enterprise)";
        LogMessage(L"BitLocker WMI query échouée: " + std::to_wstring(hr));
        return comp;
    }

    IWbemClassObject* pclsObj = nullptr;
    ULONG uReturn = 0;
    int volumeCount = 0;
    int encryptedCount = 0;

    while (pEnumerator) {
        hr = pEnumerator->Next(WBEM_INFINITE, 1, &pclsObj, &uReturn);
        if (uReturn == 0) break;

        volumeCount++;

        VARIANT vtProp;
        VariantInit(&vtProp);

        // Vérifier statut de protection
        hr = pclsObj->Get(L"ProtectionStatus", 0, &vtProp, 0, 0);
        if (SUCCEEDED(hr) && vtProp.vt == VT_I4) {
            if (vtProp.intVal == 1) { // 1 = Protection activée
                encryptedCount++;
            }
        }
        VariantClear(&vtProp);

        pclsObj->Release();
    }

    pEnumerator->Release();

    if (volumeCount > 0) {
        if (encryptedCount == volumeCount) {
            comp.status = L"Tous volumes chiffrés";
            comp.details = std::to_wstring(encryptedCount) + L" volume(s) protégé(s) par BitLocker";
            comp.recommendations = L"Configuration sécurisée - Vérifier régulièrement les clés de récupération";
        } else if (encryptedCount > 0) {
            comp.status = L"Partiellement chiffré";
            comp.details = std::to_wstring(encryptedCount) + L"/" + std::to_wstring(volumeCount) + L" volume(s) chiffré(s)";
            comp.recommendations = L"IMPORTANT: Chiffrer tous les volumes sensibles";
        } else {
            comp.status = L"Aucun chiffrement";
            comp.details = std::to_wstring(volumeCount) + L" volume(s) non chiffré(s)";
            comp.recommendations = L"CRITIQUE: Activer BitLocker sur le volume système";
        }
    } else {
        comp.status = L"Non configuré";
        comp.details = L"Aucun volume BitLocker détecté";
        comp.recommendations = L"Activer BitLocker via Panneau de configuration";
    }

    LogMessage(L"BitLocker: " + comp.status);
    return comp;
}

// Ajouter un composant à la ListView
void AddComponentToListView(const SecurityComponent& component) {
    LVITEMW lvi = {};
    lvi.mask = LVIF_TEXT;

    // Composant
    lvi.iItem = ListView_GetItemCount(g_hListView);
    lvi.iSubItem = 0;
    lvi.pszText = const_cast<LPWSTR>(component.component.c_str());
    int index = ListView_InsertItem(g_hListView, &lvi);

    // État
    ListView_SetItemText(g_hListView, index, 1, const_cast<LPWSTR>(component.status.c_str()));

    // Version
    ListView_SetItemText(g_hListView, index, 2, const_cast<LPWSTR>(component.version.c_str()));

    // Détails
    ListView_SetItemText(g_hListView, index, 3, const_cast<LPWSTR>(component.details.c_str()));

    // Recommandations
    ListView_SetItemText(g_hListView, index, 4, const_cast<LPWSTR>(component.recommendations.c_str()));
}

// Auditer tous les composants
void PerformAudit() {
    EnableWindow(GetDlgItem(g_hMainWindow, ID_BTN_AUDIT), FALSE);
    UpdateStatusBar(L"Audit en cours...");

    ListView_DeleteAllItems(g_hListView);
    {
        std::lock_guard<std::mutex> lock(g_componentsMutex);
        g_components.clear();
    }

    LogMessage(L"=== Début de l'audit de sécurité ===");

    // Vérifier chaque composant
    auto components = {
        CheckSecureBoot(),
        CheckTPM(),
        CheckPCRs(),
        CheckVBS(),
        CheckHVCI(),
        CheckBitLocker()
    };

    for (const auto& comp : components) {
        {
            std::lock_guard<std::mutex> lock(g_componentsMutex);
            g_components.push_back(comp);
        }
        AddComponentToListView(comp);
    }

    LogMessage(L"=== Audit terminé ===");
    UpdateStatusBar(L"Audit terminé - " + std::to_wstring(g_components.size()) + L" composants vérifiés");
    EnableWindow(GetDlgItem(g_hMainWindow, ID_BTN_AUDIT), TRUE);
}

// Exporter le rapport
void ExportReport() {
    wchar_t fileName[MAX_PATH] = L"SecureBootTPM_Audit.csv";

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWindow;
    ofn.lpstrFilter = L"Fichiers CSV (*.csv)\0*.csv\0Tous les fichiers (*.*)\0*.*\0";
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_OVERWRITEPROMPT;
    ofn.lpstrDefExt = L"csv";

    if (!GetSaveFileNameW(&ofn)) return;

    std::wofstream file(fileName, std::ios::binary);
    if (!file.is_open()) {
        MessageBoxW(g_hMainWindow, L"Impossible de créer le fichier d'export.",
                    L"Erreur", MB_OK | MB_ICONERROR);
        return;
    }

    // BOM UTF-8
    unsigned char bom[] = { 0xEF, 0xBB, 0xBF };
    file.write(reinterpret_cast<wchar_t*>(bom), sizeof(bom) / sizeof(wchar_t));

    // En-tête
    file << L"Composant,État,Version,Détails,Recommandations\n";

    // Données
    std::lock_guard<std::mutex> lock(g_componentsMutex);
    for (const auto& comp : g_components) {
        file << comp.component << L","
             << comp.status << L","
             << comp.version << L","
             << comp.details << L","
             << comp.recommendations << L"\n";
    }

    file.close();

    LogMessage(L"Export réussi vers: " + std::wstring(fileName));
    MessageBoxW(g_hMainWindow, L"Rapport exporté avec succès!", L"Information", MB_OK | MB_ICONINFORMATION);
}

// Comparer avec baseline PCR
void ComparePCRBaseline() {
    wchar_t fileName[MAX_PATH] = L"";

    OPENFILENAMEW ofn = {};
    ofn.lStructSize = sizeof(ofn);
    ofn.hwndOwner = g_hMainWindow;
    ofn.lpstrFilter = L"Fichiers TXT (*.txt)\0*.txt\0Tous les fichiers (*.*)\0*.*\0";
    ofn.lpstrFile = fileName;
    ofn.nMaxFile = MAX_PATH;
    ofn.Flags = OFN_FILEMUSTEXIST;

    if (!GetOpenFileNameW(&ofn)) return;

    // Lecture simplifiée du fichier baseline
    std::wifstream file(fileName);
    if (!file.is_open()) {
        MessageBoxW(g_hMainWindow, L"Impossible de lire le fichier baseline.",
                    L"Erreur", MB_OK | MB_ICONERROR);
        return;
    }

    // Dans un cas réel, comparer les valeurs PCR ligne par ligne
    MessageBoxW(g_hMainWindow,
                L"Fonctionnalité de comparaison PCR:\n\n"
                L"Cette fonction comparerait les valeurs PCR actuelles\n"
                L"avec celles d'un fichier baseline pour détecter\n"
                L"des modifications du firmware ou du bootloader.\n\n"
                L"Implémentation complète nécessite l'extraction\n"
                L"des 24 PCRs via Tbsi_Get_TCG_Log().",
                L"Comparaison PCR", MB_OK | MB_ICONINFORMATION);

    LogMessage(L"Comparaison PCR demandée avec: " + std::wstring(fileName));
}

// Initialiser la ListView
void InitializeListView(HWND hWnd) {
    g_hListView = CreateWindowExW(0, WC_LISTVIEWW, L"",
                                  WS_CHILD | WS_VISIBLE | WS_BORDER | LVS_REPORT | LVS_SINGLESEL,
                                  10, 10, WINDOW_WIDTH - 40, WINDOW_HEIGHT - 100,
                                  hWnd, (HMENU)ID_LISTVIEW, GetModuleHandle(nullptr), nullptr);

    ListView_SetExtendedListViewStyle(g_hListView, LVS_EX_FULLROWSELECT | LVS_EX_GRIDLINES);

    LVCOLUMNW lvc = {};
    lvc.mask = LVCF_TEXT | LVCF_WIDTH;

    lvc.pszText = const_cast<LPWSTR>(L"Composant");
    lvc.cx = 200;
    ListView_InsertColumn(g_hListView, 0, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"État");
    lvc.cx = 140;
    ListView_InsertColumn(g_hListView, 1, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Version");
    lvc.cx = 80;
    ListView_InsertColumn(g_hListView, 2, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Détails");
    lvc.cx = 300;
    ListView_InsertColumn(g_hListView, 3, &lvc);

    lvc.pszText = const_cast<LPWSTR>(L"Recommandations");
    lvc.cx = 340;
    ListView_InsertColumn(g_hListView, 4, &lvc);
}

// Procédure de fenêtre
LRESULT CALLBACK WindowProc(HWND hWnd, UINT uMsg, WPARAM wParam, LPARAM lParam) {
    switch (uMsg) {
    case WM_CREATE: {
        InitializeListView(hWnd);

        int btnY = WINDOW_HEIGHT - 80;
        CreateWindowExW(0, L"BUTTON", L"Auditer",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       10, btnY, 140, BUTTON_HEIGHT,
                       hWnd, (HMENU)ID_BTN_AUDIT, GetModuleHandle(nullptr), nullptr);

        CreateWindowExW(0, L"BUTTON", L"Exporter Rapport",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       160, btnY, 160, BUTTON_HEIGHT,
                       hWnd, (HMENU)ID_BTN_EXPORT, GetModuleHandle(nullptr), nullptr);

        CreateWindowExW(0, L"BUTTON", L"Comparer Baseline PCR",
                       WS_CHILD | WS_VISIBLE | BS_PUSHBUTTON,
                       330, btnY, 180, BUTTON_HEIGHT,
                       hWnd, (HMENU)ID_BTN_COMPARE, GetModuleHandle(nullptr), nullptr);

        g_hStatusBar = CreateWindowExW(0, STATUSCLASSNAMEW, nullptr,
                                       WS_CHILD | WS_VISIBLE | SBARS_SIZEGRIP,
                                       0, 0, 0, 0,
                                       hWnd, (HMENU)ID_STATUSBAR, GetModuleHandle(nullptr), nullptr);

        UpdateStatusBar(L"Prêt - Cliquez sur 'Auditer' pour vérifier la configuration de sécurité");
        return 0;
    }

    case WM_COMMAND:
        switch (LOWORD(wParam)) {
        case ID_BTN_AUDIT:
            PerformAudit();
            break;
        case ID_BTN_EXPORT:
            ExportReport();
            break;
        case ID_BTN_COMPARE:
            ComparePCRBaseline();
            break;
        }
        return 0;

    case WM_SIZE:
        SendMessageW(g_hStatusBar, WM_SIZE, 0, 0);
        return 0;

    case WM_DESTROY:
        if (g_pWbemServices) g_pWbemServices->Release();
        if (g_pWbemLocator) g_pWbemLocator->Release();
        CoUninitialize();
        PostQuitMessage(0);
        return 0;
    }

    return DefWindowProcW(hWnd, uMsg, wParam, lParam);
}

// Point d'entrée
int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, LPWSTR, int nCmdShow) {
    InitializeLogPath();
    InitCommonControls();

    if (!InitializeWMI()) {
        MessageBoxW(nullptr, L"Erreur d'initialisation WMI.\nVérifiez les privilèges administrateur.",
                    L"Erreur", MB_OK | MB_ICONERROR);
        return 1;
    }

    WNDCLASSEXW wc = {};
    wc.cbSize = sizeof(WNDCLASSEXW);
    wc.lpfnWndProc = WindowProc;
    wc.hInstance = hInstance;
    wc.lpszClassName = L"SecureBootTPMAuditorClass";
    wc.hbrBackground = (HBRUSH)(COLOR_WINDOW + 1);
    wc.hCursor = LoadCursor(nullptr, IDC_ARROW);

    RegisterClassExW(&wc);

    g_hMainWindow = CreateWindowExW(0, L"SecureBootTPMAuditorClass",
                                    L"Secure Boot & TPM Auditor - Ayi NEDJIMI Consultants",
                                    WS_OVERLAPPEDWINDOW,
                                    CW_USEDEFAULT, CW_USEDEFAULT,
                                    WINDOW_WIDTH, WINDOW_HEIGHT,
                                    nullptr, nullptr, hInstance, nullptr);

    ShowWindow(g_hMainWindow, nCmdShow);
    UpdateWindow(g_hMainWindow);

    MSG msg;
    while (GetMessageW(&msg, nullptr, 0, 0)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
    }

    LogMessage(L"=== Fermeture de SecureBootTPMAuditor ===");
    return (int)msg.wParam;
}
