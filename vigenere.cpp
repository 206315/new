/*
 * 维吉尼亚密码机 (Vigenère Cipher)
 * 纯标准 C++17，零依赖，跨平台可移植
 * 编译: g++ -std=c++17 -o vigenere vigenere.cpp
 *       cl /std:c++17 /EHsc vigenere.cpp  (MSVC)
 */

#include <iostream>
#include <string>
#include <cctype>
#include <limits>
#include <algorithm>
#include <vector>
#include <array>
#include <numeric>
#include <cmath>
#include <iomanip>
#include <set>
#include <functional>

// ==================== 核心算法 ====================

std::string vigenereEncrypt(const std::string& plaintext, const std::string& key) {
    std::string result;
    result.reserve(plaintext.size());
    int ki = 0;
    for (char c : plaintext) {
        if (std::isalpha(static_cast<unsigned char>(c))) {
            char base = std::isupper(static_cast<unsigned char>(c)) ? 'A' : 'a';
            int shift = std::toupper(static_cast<unsigned char>(key[ki % key.size()])) - 'A';
            result += static_cast<char>((c - base + shift) % 26 + base);
            ki++;
        } else {
            result += c;
        }
    }
    return result;
}

std::string vigenereDecrypt(const std::string& ciphertext, const std::string& key) {
    std::string result;
    result.reserve(ciphertext.size());
    int ki = 0;
    for (char c : ciphertext) {
        if (std::isalpha(static_cast<unsigned char>(c))) {
            char base = std::isupper(static_cast<unsigned char>(c)) ? 'A' : 'a';
            int shift = std::toupper(static_cast<unsigned char>(key[ki % key.size()])) - 'A';
            result += static_cast<char>((c - base - shift + 26) % 26 + base);
            ki++;
        } else {
            result += c;
        }
    }
    return result;
}

// ==================== 密文破解 (无密钥推测明文) ====================

// 英文字母频率表 (A-Z)
static const double ENGLISH_FREQ[26] = {
    0.08167, 0.01492, 0.02782, 0.04253, 0.12702, 0.02228, 0.02015,
    0.06094, 0.06966, 0.00153, 0.00772, 0.04025, 0.02406, 0.06749,
    0.07507, 0.01929, 0.00095, 0.05987, 0.06327, 0.09056, 0.02758,
    0.00978, 0.02360, 0.00150, 0.01974, 0.00074
};

// 提取密文中的纯字母（全部转大写）
std::string extractLetters(const std::string& text) {
    std::string letters;
    for (char c : text)
        if (std::isalpha(static_cast<unsigned char>(c)))
            letters += std::toupper(static_cast<unsigned char>(c));
    return letters;
}

// 计算重合指数 (Index of Coincidence)
double calcIC(const std::string& text) {
    int freq[26] = {};
    for (char c : text) freq[c - 'A']++;
    double n = static_cast<double>(text.size());
    if (n <= 1) return 0.0;
    double sum = 0.0;
    for (int i = 0; i < 26; i++)
        sum += freq[i] * (freq[i] - 1.0);
    return sum / (n * (n - 1.0));
}

// 使用重合指数估计密钥长度，返回候选长度列表（按 IC 接近英文的程度排序）
std::vector<std::pair<int, double>> estimateKeyLengths(const std::string& letters, int maxLen = 20) {
    std::vector<std::pair<int, double>> candidates;
    const double ENGLISH_IC = 0.0667;

    for (int kl = 1; kl <= std::min(maxLen, static_cast<int>(letters.size()) / 2); kl++) {
        double avgIC = 0.0;
        for (int i = 0; i < kl; i++) {
            std::string group;
            for (size_t j = i; j < letters.size(); j += kl)
                group += letters[j];
            avgIC += calcIC(group);
        }
        avgIC /= kl;
        candidates.push_back({kl, avgIC});
    }

    // 按 IC 与英文 IC 的接近程度排序
    std::sort(candidates.begin(), candidates.end(),
        [&](const auto& a, const auto& b) {
            return std::abs(a.second - ENGLISH_IC) < std::abs(b.second - ENGLISH_IC);
        });
    return candidates;
}

// 卡方检验：评估频率分布与英文的匹配度（越小越好）
double chiSquared(const int freq[26], int total) {
    double chi = 0.0;
    for (int i = 0; i < 26; i++) {
        double expected = total * ENGLISH_FREQ[i];
        if (expected > 0) {
            double diff = freq[i] - expected;
            chi += (diff * diff) / expected;
        }
    }
    return chi;
}

// 对单个列找最优的 shift（返回按卡方值排序的前 N 个 shift）
std::vector<std::pair<int, double>> bestShifts(const std::string& group, int topN = 3) {
    int total = static_cast<int>(group.size());
    std::vector<std::pair<int, double>> results;

    for (int shift = 0; shift < 26; shift++) {
        int freq[26] = {};
        for (char c : group)
            freq[(c - 'A' - shift + 26) % 26]++;
        results.push_back({shift, chiSquared(freq, total)});
    }

    std::sort(results.begin(), results.end(),
        [](const auto& a, const auto& b) { return a.second < b.second; });
    results.resize(topN);
    return results;
}

// 用推测的密钥解密，保留原文的大小写和非字母字符
std::string decryptWithKey(const std::string& originalText, const std::string& key) {
    return vigenereDecrypt(originalText, key);
}

// 评估明文的整体质量（卡方值越小越像英文）
double scorePlaintext(const std::string& text) {
    int freq[26] = {};
    int total = 0;
    for (char c : text) {
        if (std::isalpha(static_cast<unsigned char>(c))) {
            freq[std::toupper(static_cast<unsigned char>(c)) - 'A']++;
            total++;
        }
    }
    if (total == 0) return 1e9;
    return chiSquared(freq, total);
}

// 结构体：存储一个破解候选结果
struct CrackResult {
    std::string key;
    std::string plaintext;
    double score;
    int keyLength;
};

// 主破解函数：返回最优的 N 个结果
std::vector<CrackResult> crackVigenere(const std::string& ciphertext, int topN = 10) {
    std::string letters = extractLetters(ciphertext);
    if (letters.size() < 10) return {}; // 太短无法有效分析

    auto keyLengthCandidates = estimateKeyLengths(letters);

    std::vector<CrackResult> allResults;
    std::set<std::string> seenKeys; // 去重

    // 对每个候选密钥长度
    int klTried = 0;
    for (auto& [kl, ic] : keyLengthCandidates) {
        if (klTried >= 8) break; // 最多尝试 8 种密钥长度
        klTried++;

        // 分组
        std::vector<std::string> groups(kl);
        for (size_t i = 0; i < letters.size(); i++)
            groups[i % kl] += letters[i];

        // 对每个位置找前2个最优 shift
        std::vector<std::vector<std::pair<int,double>>> columnShifts(kl);
        for (int i = 0; i < kl; i++)
            columnShifts[i] = bestShifts(groups[i], 2);

        // 生成组合（每列取 top1 或 top2，限制总组合数）
        // 先用全部 top1 生成最优密钥
        std::string baseKey(kl, 'A');
        for (int i = 0; i < kl; i++)
            baseKey[i] = 'A' + columnShifts[i][0].first;

        if (seenKeys.find(baseKey) == seenKeys.end()) {
            seenKeys.insert(baseKey);
            std::string pt = decryptWithKey(ciphertext, baseKey);
            allResults.push_back({baseKey, pt, scorePlaintext(pt), kl});
        }

        // 对每个位置替换为 top2 生成变体
        for (int i = 0; i < kl; i++) {
            if (columnShifts[i].size() < 2) continue;
            std::string varKey = baseKey;
            varKey[i] = 'A' + columnShifts[i][1].first;
            if (seenKeys.find(varKey) == seenKeys.end()) {
                seenKeys.insert(varKey);
                std::string pt = decryptWithKey(ciphertext, varKey);
                allResults.push_back({varKey, pt, scorePlaintext(pt), kl});
            }
        }
    }

    // 按评分排序
    std::sort(allResults.begin(), allResults.end(),
        [](const CrackResult& a, const CrackResult& b) { return a.score < b.score; });

    if (static_cast<int>(allResults.size()) > topN)
        allResults.resize(topN);
    return allResults;
}

// ==================== 辅助函数 ====================

bool isValidKey(const std::string& key) {
    if (key.empty()) return false;
    return std::all_of(key.begin(), key.end(),
        [](char c) { return std::isalpha(static_cast<unsigned char>(c)); });
}

void clearInput() {
    std::cin.clear();
    std::cin.ignore(std::numeric_limits<std::streamsize>::max(), '\n');
}

std::string readMultiLine() {
    std::string line, text;
    while (std::getline(std::cin, line)) {
        if (line == ".") break;
        if (!text.empty()) text += '\n';
        text += line;
    }
    return text;
}

void printSeparator(char ch = '-', int len = 50) {
    std::cout << std::string(len, ch) << '\n';
}

// ==================== 显示维吉尼亚方阵 ====================

void printVigenereTable() {
    printSeparator('=', 56);
    std::cout << "          维吉尼亚方阵 (Vigenere Tableau)\n";
    printSeparator('=', 56);

    // 表头
    std::cout << "    ";
    for (int i = 0; i < 26; i++)
        std::cout << static_cast<char>('A' + i) << ' ';
    std::cout << '\n';
    std::cout << "    ";
    for (int i = 0; i < 26; i++)
        std::cout << "--";
    std::cout << '\n';

    // 行
    for (int r = 0; r < 26; r++) {
        std::cout << static_cast<char>('A' + r) << " | ";
        for (int c = 0; c < 26; c++) {
            std::cout << static_cast<char>('A' + (r + c) % 26) << ' ';
        }
        std::cout << '\n';
    }
    std::cout << '\n';
}

// ==================== 主界面 ====================

void printMenu() {
    printSeparator('=', 50);
    std::cout << R"(
   __     ___                            
   \ \   / (_) __ _  ___ _ __   ___ _ __ ___ 
    \ \ / /| |/ _` |/ _ \ '_ \ / _ \ '__/ _ \
     \ V / | | (_| |  __/ | | |  __/ | |  __/
      \_/  |_|\__, |\___|_| |_|\___|_|  \___|
              |___/       Cipher Machine

)";
    printSeparator('=', 50);
    std::cout << "  [1] 加密 (Encrypt)\n";
    std::cout << "  [2] 解密 (Decrypt)\n";
    std::cout << "  [3] 暴力破解 (Crack without key)\n";
    std::cout << "  [4] 查看维吉尼亚方阵\n";
    std::cout << "  [5] 加密原理说明\n";
    std::cout << "  [0] 退出 (Exit)\n";
    printSeparator('-', 50);
    std::cout << "  请选择: ";
}

void printPrinciple() {
    printSeparator('=', 50);
    std::cout << R"(
  维吉尼亚密码 (Vigenere Cipher) 原理
  ====================================

  维吉尼亚密码是一种多表替换密码，由法国
  密码学家布莱斯·德·维吉尼亚于16世纪提出。

  【加密过程】
  1. 选择一个密钥（仅由英文字母组成）
  2. 将密钥重复排列，使其长度与明文相同
  3. 对每个字母：
     密文字母 = (明文字母 + 密钥字母) mod 26

  【解密过程】
     明文字母 = (密文字母 - 密钥字母 + 26) mod 26

  【示例】
  明文:  HELLO WORLD
  密钥:  KEYKE YKEYK
  密文:  RIJVS UYVJN

  非字母字符（数字、标点、空格）保持不变。

)";
    printSeparator('=', 50);
}

void doEncryptDecrypt(bool decrypt) {
    printSeparator('=', 50);
    std::cout << (decrypt ? "  [ 解密模式 ]\n" : "  [ 加密模式 ]\n");
    printSeparator('-', 50);

    // 输入密钥
    std::string key;
    while (true) {
        std::cout << "  密钥 (仅英文字母): ";
        std::getline(std::cin, key);
        // 去除空格
        key.erase(std::remove(key.begin(), key.end(), ' '), key.end());
        if (isValidKey(key)) break;
        std::cout << "  [!] 密钥无效，请只输入英文字母。\n";
    }

    // 输入文本
    std::cout << "\n  请输入" << (decrypt ? "密文" : "明文")
              << "（多行输入，单独输入 . 结束）:\n";
    printSeparator('-', 50);
    std::string text = readMultiLine();

    if (text.empty()) {
        std::cout << "  [!] 输入为空。\n";
        return;
    }

    // 执行加密/解密
    std::string result = decrypt ? vigenereDecrypt(text, key) : vigenereEncrypt(text, key);

    // 输出结果
    std::cout << '\n';
    printSeparator('=', 50);
    std::cout << "  " << (decrypt ? "解密结果:" : "加密结果:") << '\n';
    printSeparator('-', 50);
    std::cout << result << '\n';
    printSeparator('=', 50);

    // 显示对照
    std::cout << "\n  [对照]\n";
    std::cout << "  密钥: " << key << '\n';
    std::cout << "  输入: " << text.substr(0, 60) << (text.size() > 60 ? "..." : "") << '\n';
    std::cout << "  输出: " << result.substr(0, 60) << (result.size() > 60 ? "..." : "") << '\n';
    std::cout << '\n';
}

// ==================== 简单破解法1: 频率直推法 ====================
// 原理：英文中 E 最常见。每列最频繁的密文字母假设对应 E，
//       shift = 最频繁字母 - E，直接推出密钥。

std::string crackByFrequencyDirect(const std::string& letters, int keyLen) {
    std::string key(keyLen, 'A');
    for (int col = 0; col < keyLen; col++) {
        int freq[26] = {};
        for (size_t j = col; j < letters.size(); j += keyLen)
            freq[letters[j] - 'A']++;
        // 找最频繁的字母
        int maxIdx = 0;
        for (int i = 1; i < 26; i++)
            if (freq[i] > freq[maxIdx]) maxIdx = i;
        // 假设它对应 E (index 4)
        key[col] = 'A' + (maxIdx - 4 + 26) % 26;
    }
    return key;
}

// ==================== 简单破解法2: 字典攻击 ====================
// 原理：用常见英文单词当密钥逐个尝试解密，评分找最像英文的。

static const char* COMMON_KEYS[] = {
    "THE", "AND", "FOR", "ARE", "BUT", "NOT", "YOU", "ALL",
    "HER", "WAS", "ONE", "OUR", "OUT", "HAS", "HIS", "HOW",
    "KEY", "MAN", "NEW", "NOW", "OLD", "SEE", "WAY", "WHO",
    "BOY", "DID", "GET", "LET", "SAY", "SHE", "TOO", "USE",
    "SECRET", "CIPHER", "CODE", "PASS", "WORD", "PASSWORD",
    "HELLO", "WORLD", "LEMON", "KING", "QUEEN", "LOVE",
    "ATTACK", "DEFEND", "ALPHA", "BRAVO", "DELTA", "GAMMA",
    "FIRE", "WATER", "EARTH", "LIGHT", "DARK", "MOON", "SUN",
    "STAR", "GOLD", "TEST", "DEMO", "SAFE", "LOCK", "OPEN",
    "HIDE", "FIND", "SEEK", "TRUE", "BLUE", "LION", "WOLF",
    "EAGLE", "SNAKE", "TIGER", "BEAR", "FISH", "BIRD", "ROSE",
    "JAVA", "RUBY", "PYTHON", "LINUX", "APPLE", "DREAM",
    "PEACE", "POWER", "SUPER", "MAGIC", "NIGHT", "STORM",
    "GHOST", "ANGEL", "DEVIL", "SWORD", "SHIELD", "CROWN",
    "KNIGHT", "CASTLE", "DRAGON", "SHADOW", "PHOENIX",
    "CRYPTO", "ENIGMA", "VIGENERE", "BACON", "MORSE",
    "ABCDEF", "QWERTY", "AAAAA", "ZZZZZ",
    "AB", "BA", "AC", "CA", "AD", "AZ",
    "ABC", "XYZ", "ACE", "SPY", "WAR", "WIN",
    nullptr
};

std::vector<CrackResult> crackByDictionary(const std::string& ciphertext) {
    std::vector<CrackResult> results;
    for (int i = 0; COMMON_KEYS[i] != nullptr; i++) {
        std::string key = COMMON_KEYS[i];
        std::string pt = vigenereDecrypt(ciphertext, key);
        double sc = scorePlaintext(pt);
        results.push_back({key, pt, sc, static_cast<int>(key.size())});
    }
    std::sort(results.begin(), results.end(),
        [](const CrackResult& a, const CrackResult& b) { return a.score < b.score; });
    if (results.size() > 10) results.resize(10);
    return results;
}

// ==================== 输出破解结果（通用） ====================

void printCrackResults(const std::vector<CrackResult>& results, const std::string& ciphertext) {
    if (results.empty()) {
        std::cout << "\n  [!] 未能找到有效的破解结果。\n";
        return;
    }

    std::cout << "\n";
    printSeparator('=', 50);
    std::cout << "  最可能的 " << results.size() << " 个明文:\n";
    printSeparator('=', 50);

    for (size_t i = 0; i < results.size(); i++) {
        auto& r = results[i];
        std::cout << "\n  ---- #" << (i + 1) << " ----\n";
        std::cout << "  密钥: " << r.key
                  << " (长度 " << r.keyLength << ")\n";
        std::cout << "  评分: " << std::fixed << std::setprecision(2)
                  << r.score << " (越小越好)\n";
        printSeparator('-', 50);

        std::string preview = r.plaintext;
        bool truncated = false;
        if (preview.size() > 200) {
            preview = preview.substr(0, 200);
            truncated = true;
        }
        std::cout << "  " << preview;
        if (truncated) std::cout << "...";
        std::cout << '\n';
    }

    std::cout << "\n  输入编号(1-" << results.size()
              << ")查看完整明文，或按 Enter 跳过: ";
    std::string input;
    std::getline(std::cin, input);

    if (!input.empty()) {
        try {
            int idx = std::stoi(input);
            if (idx >= 1 && idx <= static_cast<int>(results.size())) {
                auto& r = results[idx - 1];
                std::cout << '\n';
                printSeparator('=', 50);
                std::cout << "  #" << idx << " 完整明文 (密钥: "
                          << r.key << ")\n";
                printSeparator('-', 50);
                std::cout << r.plaintext << '\n';
                printSeparator('=', 50);
            } else {
                std::cout << "  [!] 编号超出范围。\n";
            }
        } catch (...) {
            std::cout << "  [!] 无效输入。\n";
        }
    }
    std::cout << '\n';
}

// ==================== 暴力破解主菜单 ====================

void doCrack() {
    printSeparator('=', 50);
    std::cout << "  [ 暴力破解模式 - 无密钥推测明文 ]\n";
    printSeparator('=', 50);
    std::cout << "\n  请选择破解方法:\n";
    std::cout << "  [A] 频率直推法 (最简单)\n";
    std::cout << "      每列最频繁字母=E，直接推密钥\n";
    std::cout << "  [B] 字典攻击法 (简单)\n";
    std::cout << "      用常见单词当密钥逐个尝试\n";
    std::cout << "  [C] 统计分析法 (精确)\n";
    std::cout << "      重合指数+卡方频率分析\n";
    printSeparator('-', 50);
    std::cout << "  选择 (A/B/C): ";

    std::string method;
    std::getline(std::cin, method);
    if (method.empty()) method = "C";
    char m = std::toupper(static_cast<unsigned char>(method[0]));

    // 输入密文
    std::cout << "\n  请输入密文（多行输入，单独输入 . 结束）:\n";
    printSeparator('-', 50);
    std::string ciphertext = readMultiLine();

    if (ciphertext.empty()) {
        std::cout << "  [!] 输入为空。\n";
        return;
    }

    std::string letters = extractLetters(ciphertext);
    if (letters.size() < 6) {
        std::cout << "  [!] 密文字母太少，无法分析。\n";
        return;
    }

    std::cout << "\n  密文字母数: " << letters.size() << '\n';

    if (m == 'A') {
        // ===== 频率直推法 =====
        printSeparator('=', 50);
        std::cout << "  [ 频率直推法 ]\n";
        std::cout << "  原理: 每列最频繁的字母假设=E\n";
        printSeparator('-', 50);

        // 先估计密钥长度
        auto klCandidates = estimateKeyLengths(letters);
        std::vector<CrackResult> results;
        std::set<std::string> seen;

        for (int i = 0; i < std::min(10, static_cast<int>(klCandidates.size())); i++) {
            int kl = klCandidates[i].first;
            std::string key = crackByFrequencyDirect(letters, kl);
            if (seen.count(key)) continue;
            seen.insert(key);
            std::string pt = vigenereDecrypt(ciphertext, key);
            results.push_back({key, pt, scorePlaintext(pt), kl});
        }

        std::sort(results.begin(), results.end(),
            [](const CrackResult& a, const CrackResult& b) { return a.score < b.score; });
        if (results.size() > 10) results.resize(10);
        printCrackResults(results, ciphertext);

    } else if (m == 'B') {
        // ===== 字典攻击法 =====
        printSeparator('=', 50);
        std::cout << "  [ 字典攻击法 ]\n";
        std::cout << "  原理: 用常见英文单词当密钥逐个尝试\n";
        std::cout << "  (内置 " << [](){ int n=0; while(COMMON_KEYS[n]) n++; return n; }()
                  << " 个常见密钥)\n";
        printSeparator('-', 50);

        auto results = crackByDictionary(ciphertext);
        printCrackResults(results, ciphertext);

    } else {
        // ===== 统计分析法 (原有方法) =====
        printSeparator('=', 50);
        std::cout << "  [ 统计分析法 ]\n";
        std::cout << "  原理: 重合指数估密钥长度 + 卡方频率分析\n";
        printSeparator('-', 50);

        if (letters.size() < 10) {
            std::cout << "  [!] 密文太短（需至少10个字母）。\n";
            return;
        }

        // 显示密钥长度分析
        auto klCandidates = estimateKeyLengths(letters);
        std::cout << "\n  密钥长度估计:\n";
        printSeparator('-', 50);
        std::cout << std::fixed << std::setprecision(4);
        std::cout << "  长度  |  重合指数 (IC)  |  偏差\n";
        printSeparator('-', 50);
        for (int i = 0; i < std::min(5, static_cast<int>(klCandidates.size())); i++) {
            auto& [kl, ic] = klCandidates[i];
            double diff = std::abs(ic - 0.0667);
            std::cout << "   " << std::setw(2) << kl
                      << "    |    " << std::setw(6) << ic
                      << "       |  " << std::setw(6) << diff << '\n';
        }
        std::cout << "  (英文 IC ≈ 0.0667)\n";

        auto results = crackVigenere(ciphertext, 10);
        printCrackResults(results, ciphertext);
    }
}

// ==================== 程序入口 ====================

int main() {
#ifdef _WIN32
    // Windows 控制台 UTF-8 支持
    system("chcp 65001 >nul 2>&1");
#endif

    while (true) {
        printMenu();

        std::string choice;
        std::getline(std::cin, choice);

        if (choice == "1") {
            doEncryptDecrypt(false);
        } else if (choice == "2") {
            doEncryptDecrypt(true);
        } else if (choice == "3") {
            doCrack();
        } else if (choice == "4") {
            printVigenereTable();
        } else if (choice == "5") {
            printPrinciple();
        } else if (choice == "0") {
            std::cout << "\n  再见！(Goodbye)\n\n";
            break;
        } else {
            std::cout << "  [!] 无效选项，请重新选择。\n";
        }

        std::cout << "  按 Enter 继续...";
        std::cin.get();
    }

    return 0;
}
