package com.zenx.vigilant

import android.os.Bundle
import android.content.Intent
import android.net.Uri
import android.widget.Toast
import android.provider.Settings
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.animation.AnimatedContent
import androidx.compose.animation.animateContentSize
import androidx.compose.animation.core.RepeatMode
import androidx.compose.animation.core.animateFloat
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.infiniteRepeatable
import androidx.compose.animation.core.rememberInfiniteTransition
import androidx.compose.animation.core.tween
import androidx.compose.foundation.background
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.rounded.*
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.zenx.vigilant.security.ApkInspector
import com.zenx.vigilant.security.BackgroundScanScheduler
import com.zenx.vigilant.security.ApkReport
import com.zenx.vigilant.security.AppFinding
import com.zenx.vigilant.security.DeviceScanner
import com.zenx.vigilant.security.LinkInspector
import com.zenx.vigilant.security.LinkReport
import com.zenx.vigilant.security.MalwareBazaarClient
import com.zenx.vigilant.security.MalwareBazaarResult
import com.zenx.vigilant.security.SignedThreatFeedClient
import com.zenx.vigilant.security.ThreatFeedLookupResult
import androidx.compose.ui.text.input.PasswordVisualTransformation
import com.zenx.vigilant.security.ScanHistoryStore
import com.zenx.vigilant.security.ScanRecord
import java.text.SimpleDateFormat
import java.util.Date
import java.util.Locale
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext

private val Ink = Color(0xFF080D12)
private val Panel = Color(0xFF111A22)
private val Panel2 = Color(0xFF17232D)
private val Mint = Color(0xFF63F5D2)
private val Muted = Color(0xFF91A1AE)
private val White = Color(0xFFEAF3F6)
private val Amber = Color(0xFFFFC56E)
private val Red = Color(0xFFFF7777)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContent { VigilantApp() }
    }
}

@Composable
private fun VigilantApp() {
    var selected by remember { mutableIntStateOf(0) }
    var scanning by remember { mutableStateOf(false) }
    var scanComplete by remember { mutableStateOf(false) }
    var findings by remember { mutableStateOf<List<AppFinding>>(emptyList()) }
    var scannedAt by remember { mutableStateOf("Ещё не проверялось") }
    val appContext = LocalContext.current
    val settingsStore = remember(appContext) { appContext.getSharedPreferences("vigilant_settings", 0) }
    var autoScan by remember { mutableStateOf(settingsStore.getBoolean("auto_scan", true)) }
    var backgroundScanEnabled by remember { mutableStateOf(settingsStore.getBoolean("background_scan", false)) }
    LaunchedEffect(backgroundScanEnabled) {
        settingsStore.edit().putBoolean("background_scan", backgroundScanEnabled).apply()
        BackgroundScanScheduler.setEnabled(appContext, backgroundScanEnabled)
    }
    val historyStore = remember(appContext) { ScanHistoryStore(appContext) }
    var history by remember { mutableStateOf(historyStore.load()) }
    val scope = rememberCoroutineScope()

    LaunchedEffect(autoScan) {
        if (autoScan && !scanComplete && !scanning) {
            scanning = true
            try {
                val result = withContext(Dispatchers.IO) { DeviceScanner(appContext).scan() }
                findings = result
                scanComplete = true
                scannedAt = "Только что"
                val now = System.currentTimeMillis()
                historyStore.save(ScanRecord(now, result.size, result.count { it.riskLevel == "Внимание" }, result.count { it.riskLevel == "Высокий" }))
                history = historyStore.load()
            } finally {
                scanning = false
            }
        }
    }

    MaterialTheme(
        colorScheme = darkColorScheme(
            background = Ink, surface = Panel, primary = Mint,
            onPrimary = Ink, onBackground = White, onSurface = White
        )
    ) {
        Scaffold(
            containerColor = Ink,
            bottomBar = {
                NavigationBar(containerColor = Panel, contentColor = Muted) {
                    val items = listOf("Обзор", "Приложения", "Ссылки", "Хеши", "Журнал", "Настройки")
                    val icons = listOf(Icons.Rounded.Shield, Icons.Rounded.Apps, Icons.Rounded.Link, Icons.Rounded.Fingerprint, Icons.Rounded.History, Icons.Rounded.Settings)
                    items.forEachIndexed { index, label ->
                        NavigationBarItem(
                            selected = selected == index,
                            onClick = { selected = index },
                            icon = { Icon(icons[index], contentDescription = label) },
                            label = { Text(label, fontSize = 10.sp) },
                            colors = NavigationBarItemDefaults.colors(
                                selectedIconColor = Mint, selectedTextColor = Mint,
                                indicatorColor = Panel2, unselectedIconColor = Muted,
                                unselectedTextColor = Muted
                            )
                        )
                    }
                }
            }
        ) { padding ->
            AnimatedContent(targetState = selected, label = "main-tabs") { tab ->
            when (tab) {
                0 -> OverviewScreen(
                    padding = padding, scanning = scanning, scanComplete = scanComplete,
                    findings = findings, scannedAt = scannedAt,
                    onScan = {
                        if (!scanning) {
                            scanning = true
                            scope.launch {
                                val result = withContext(Dispatchers.IO) {
                                    DeviceScanner(appContext).scan()
                                }
                                findings = result
                                scanComplete = true
                                scannedAt = "Только что"
                                val now = System.currentTimeMillis()
                                historyStore.save(ScanRecord(now, result.size, result.count { it.riskLevel == "Внимание" }, result.count { it.riskLevel == "Высокий" }))
                                history = historyStore.load()
                                scanning = false
                            }
                        }
                    }
                )
                1 -> AppsScreen(padding, findings, scanComplete)
                2 -> LinkCheckScreen(padding)
                3 -> HashReputationScreen(padding)
                4 -> LogScreen(padding, history)
                else -> SettingsScreen(
                    padding = padding,
                    autoScan = autoScan,
                    backgroundScanEnabled = backgroundScanEnabled,
                    onAutoScanChange = { enabled ->
                        autoScan = enabled
                        settingsStore.edit().putBoolean("auto_scan", enabled).apply()
                    },
                    onBackgroundScanChange = { enabled ->
                        backgroundScanEnabled = enabled
                    }
                )
            }
            }
        }
    }
}

@Composable
private fun OverviewScreen(
    padding: PaddingValues, scanning: Boolean, scanComplete: Boolean,
    findings: List<AppFinding>, scannedAt: String, onScan: () -> Unit
) {
    val risky = findings.count { it.riskLevel == "Высокий" }
    val attention = findings.count { it.riskLevel == "Внимание" }
    val progress by animateFloatAsState(if (scanning) 0.72f else if (scanComplete) 1f else 0.08f, animationSpec = tween(650), label = "scan")
    val pulse by rememberInfiniteTransition(label = "shield-pulse").animateFloat(
        initialValue = 1f, targetValue = 1.055f,
        animationSpec = infiniteRepeatable(tween(1100), RepeatMode.Reverse), label = "pulse"
    )
    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(padding),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 22.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(18.dp)
    ) {
        item {
            Row(verticalAlignment = Alignment.CenterVertically) {
                Box(Modifier.size(46.dp).clip(RoundedCornerShape(15.dp)).background(Panel2).graphicsLayer { scaleX = if (scanning) pulse else 1f; scaleY = if (scanning) pulse else 1f }, contentAlignment = Alignment.Center) {
                    Icon(painterResource(R.drawable.ic_vigilant_launcher), null, modifier = Modifier.size(43.dp))
                }
                Spacer(Modifier.width(11.dp))
                Column {
                    Text("VIGILANT", color = White, fontWeight = FontWeight.Black, fontSize = 21.sp, letterSpacing = 2.sp)
                    Text("ANDROID SECURITY", color = Muted, fontSize = 9.sp, letterSpacing = 2.2.sp)
                }
                Spacer(Modifier.weight(1f))
                Surface(color = Panel2, shape = CircleShape) {
                    Row(Modifier.padding(horizontal = 11.dp, vertical = 7.dp), verticalAlignment = Alignment.CenterVertically) {
                        Box(Modifier.size(7.dp).clip(CircleShape).background(if (risky > 0) Red else Mint))
                        Spacer(Modifier.width(7.dp))
                        Text(if (scanning) "СКАНИРОВАНИЕ" else "НА СВЯЗИ", color = Muted, fontSize = 9.sp, fontWeight = FontWeight.Bold)
                    }
                }
            }
        }
        item {
            Text("ТВОЁ УСТРОЙСТВО", color = Muted, fontSize = 10.sp, letterSpacing = 2.sp, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(9.dp))
            Surface(color = Panel, shape = RoundedCornerShape(22.dp), modifier = Modifier.fillMaxWidth().animateContentSize(tween(350))) {
                Column(Modifier.padding(18.dp)) {
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Column(Modifier.weight(1f)) {
                            Text(
                                when { scanning -> "Проверяем систему"; !scanComplete -> "Нужна первая проверка"; risky > 0 -> "Нужна проверка"; attention > 0 -> "Есть замечания"; else -> "Критичных сигналов не найдено" },
                                color = White, fontSize = 20.sp, fontWeight = FontWeight.Bold
                            )
                            Spacer(Modifier.height(5.dp))
                            Text(if (scanComplete) "Последняя проверка: $scannedAt" else "Запусти первое сканирование", color = Muted, fontSize = 11.sp)
                        }
                        Box(Modifier.size(70.dp).clip(CircleShape).background(Panel2).graphicsLayer { scaleX = if (scanning) pulse else 1f; scaleY = if (scanning) pulse else 1f }, contentAlignment = Alignment.Center) {
                            Icon(Icons.Rounded.VerifiedUser, null, tint = if (risky > 0) Red else Mint, modifier = Modifier.size(36.dp))
                        }
                    }
                    Spacer(Modifier.height(18.dp))
                    LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth().height(5.dp).clip(CircleShape), color = Mint, trackColor = Panel2)
                    Spacer(Modifier.height(16.dp))
                    Button(
                        onClick = onScan, enabled = !scanning,
                        modifier = Modifier.fillMaxWidth().height(52.dp),
                        shape = RoundedCornerShape(15.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Mint, contentColor = Ink)
                    ) {
                        if (scanning) CircularProgressIndicator(Modifier.size(19.dp), color = Ink, strokeWidth = 2.dp)
                        else Icon(Icons.Rounded.Search, null)
                        Spacer(Modifier.width(9.dp))
                        Text(if (scanning) "АНАЛИЗ УСТАНОВЛЕННЫХ ПРИЛОЖЕНИЙ" else "ЗАПУСТИТЬ СКАНИРОВАНИЕ", fontWeight = FontWeight.ExtraBold, fontSize = 11.sp)
                    }
                }
            }
        }
        item {
            Text("РЕЗУЛЬТАТЫ АНАЛИЗА", color = Muted, fontSize = 10.sp, letterSpacing = 2.sp, fontWeight = FontWeight.Bold)
            Row(horizontalArrangement = Arrangement.spacedBy(10.dp), modifier = Modifier.fillMaxWidth()) {
                MetricCard("ПРОВЕРЕНО", if (scanComplete) findings.size.toString() else "—", Icons.Rounded.Apps, Modifier.weight(1f), Mint)
                MetricCard("ВЫСОКИЙ РИСК", if (scanComplete) risky.toString() else "—", Icons.Rounded.WarningAmber, Modifier.weight(1f), Red)
                MetricCard("ВНИМАНИЕ", if (scanComplete) attention.toString() else "—", Icons.Rounded.Visibility, Modifier.weight(1f), Amber)
            }
        }
        item {
            Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.padding(16.dp), verticalAlignment = Alignment.Top) {
                    Icon(Icons.Rounded.Info, null, tint = Mint, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(11.dp))
                    Column {
                        Text("Прозрачная проверка", color = White, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        Spacer(Modifier.height(4.dp))
                        Text("Анализирует разрешения и опасные сочетания. Предупреждение — повод проверить приложение, а не доказательство заражения.", color = Muted, fontSize = 11.sp, lineHeight = 16.sp)
                    }
                }
            }
        }
        item { Text("VIGILANT CORE  •  VERSION ${BuildConfig.VERSION_NAME}", color = Color(0xFF53616C), fontSize = 9.sp, letterSpacing = 1.5.sp) }
    }
}

@Composable
private fun MetricCard(title: String, value: String, icon: androidx.compose.ui.graphics.vector.ImageVector, modifier: Modifier, tint: Color) {
    Surface(modifier, color = Panel, shape = RoundedCornerShape(17.dp)) {
        Column(Modifier.padding(12.dp)) {
            Icon(icon, null, tint = tint, modifier = Modifier.size(19.dp))
            Spacer(Modifier.height(13.dp))
            Text(value, color = White, fontSize = 23.sp, fontWeight = FontWeight.Bold)
            Text(title, color = Muted, fontSize = 8.sp, fontWeight = FontWeight.Bold, letterSpacing = .5.sp)
        }
    }
}

@Composable
private fun AppsScreen(padding: PaddingValues, findings: List<AppFinding>, complete: Boolean) {
    var selectedApp by remember { mutableStateOf<AppFinding?>(null) }
    var apkReport by remember { mutableStateOf<ApkReport?>(null) }
    var apkError by remember { mutableStateOf<String?>(null) }
    var inspecting by remember { mutableStateOf(false) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()
    var showOnlyRisky by remember { mutableStateOf(true) }
    val visibleFindings = remember(findings, showOnlyRisky) {
        if (showOnlyRisky) findings.filter { it.riskLevel == "Внимание" || it.riskLevel == "Высокий" } else findings
    }
    val apkPicker = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) {
            inspecting = true
            apkError = null
            apkReport = null
            scope.launch {
                try {
                    apkReport = withContext(Dispatchers.IO) { ApkInspector.inspect(context, uri) }
                } catch (error: Exception) {
                    apkError = error.message ?: "Не удалось проверить выбранный APK"
                } finally {
                    inspecting = false
                }
            }
        }
    }

    Column(Modifier.fillMaxSize().padding(padding).padding(horizontal = 20.dp)) {
        Spacer(Modifier.height(22.dp))
        Text("Приложения", color = White, fontSize = 27.sp, fontWeight = FontWeight.Bold)
        Text("Сканирование и проверка APK", color = Muted, fontSize = 11.sp)
        Spacer(Modifier.height(14.dp))
        Surface(color = Panel, shape = RoundedCornerShape(17.dp), modifier = Modifier.fillMaxWidth()) {
            Column(Modifier.padding(15.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.FileOpen, null, tint = Mint, modifier = Modifier.size(22.dp))
                    Spacer(Modifier.width(10.dp))
                    Column(Modifier.weight(1f)) {
                        Text("Проверить APK-файл", color = White, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                        Text("Выбери файл вручную — без доступа ко всему хранилищу", color = Muted, fontSize = 10.sp)
                    }
                }
                Spacer(Modifier.height(12.dp))
                Button(
                    onClick = { apkPicker.launch(arrayOf("application/vnd.android.package-archive", "application/octet-stream")) },
                    enabled = !inspecting,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(12.dp),
                    colors = ButtonDefaults.buttonColors(containerColor = Mint, contentColor = Ink)
                ) {
                    if (inspecting) {
                        CircularProgressIndicator(Modifier.size(17.dp), color = Ink, strokeWidth = 2.dp)
                    } else {
                        Icon(Icons.Rounded.DocumentScanner, null)
                    }
                    Spacer(Modifier.width(8.dp))
                    Text(if (inspecting) "АНАЛИЗ APK..." else "ВЫБРАТЬ APK", fontWeight = FontWeight.Bold, fontSize = 11.sp)
                }
                apkError?.let {
                    Spacer(Modifier.height(8.dp))
                    Text(it, color = Red, fontSize = 11.sp)
                }
            }
        }
        Spacer(Modifier.height(18.dp))
        Text("ПРИЛОЖЕНИЯ", color = Muted, fontSize = 10.sp, letterSpacing = 1.4.sp, fontWeight = FontWeight.Bold)
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            FilterChip(
                selected = showOnlyRisky,
                onClick = { showOnlyRisky = true },
                label = { Text("РИСКИ", fontSize = 10.sp) }
            )
            FilterChip(
                selected = !showOnlyRisky,
                onClick = { showOnlyRisky = false },
                label = { Text("ВСЕ", fontSize = 10.sp) }
            )
        }
        Spacer(Modifier.height(10.dp))
        if (!complete) {
            EmptyState("Сканирование не выполнено", "Запусти проверку на главном экране.")
        } else if (visibleFindings.isEmpty()) {
            EmptyState(
                if (showOnlyRisky) "Предупреждений нет" else "Приложения не найдены",
                if (showOnlyRisky) "По локальным правилам подозрительных сочетаний не найдено." else "Android не предоставил список приложений."
            )
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 20.dp)) {
                items(visibleFindings, key = { it.packageName }) { app ->
                    Surface(color = Panel, shape = RoundedCornerShape(15.dp), modifier = Modifier.fillMaxWidth().animateContentSize(tween(260)).clickable { selectedApp = app }) {
                        Row(Modifier.padding(14.dp), verticalAlignment = Alignment.CenterVertically) {
                            Box(Modifier.size(39.dp).clip(RoundedCornerShape(12.dp)).background(Panel2), contentAlignment = Alignment.Center) {
                                Icon(Icons.Rounded.Android, null, tint = Mint)
                            }
                            Spacer(Modifier.width(11.dp))
                            Column(Modifier.weight(1f)) {
                                Text(app.label, color = White, fontSize = 13.sp, fontWeight = FontWeight.SemiBold)
                                Text(app.packageName, color = Muted, fontSize = 9.sp)
                                Text(app.reason, color = Muted, fontSize = 10.sp, maxLines = 1)
                            }
                            Text(if (app.riskLevel == "Системное") "СИСТЕМНОЕ" else "${app.riskLevel.uppercase()} • ${app.riskScore}/100", color = when (app.riskLevel) { "Высокий" -> Red; "Внимание" -> Amber; else -> Mint }, fontSize = 8.sp, fontWeight = FontWeight.Bold)
                        }
                    }
                }
            }
        }
    }

    selectedApp?.let { app ->
        AlertDialog(
            onDismissRequest = { selectedApp = null },
            containerColor = Panel,
            titleContentColor = White,
            textContentColor = Muted,
            title = { Text(app.label, fontWeight = FontWeight.Bold) },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Пакет: ${app.packageName}", fontSize = 11.sp)
                    Text("${app.riskLevel} · ${app.riskScore}/100", color = when (app.riskLevel) { "Высокий" -> Red; "Внимание" -> Amber; else -> Mint }, fontWeight = FontWeight.Bold)
                    Text(app.reason, fontSize = 11.sp)
                    Text("SHA-256", color = White, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                    Text(if (app.sha256.isBlank()) "Хеш недоступен" else app.sha256, fontSize = 9.sp)
                    Text("Оценка разрешений — ориентир, не доказательство заражения.", fontSize = 10.sp)
                }
            },
            confirmButton = {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    if (app.riskLevel == "Внимание" || app.riskLevel == "Высокий") {
                        TextButton(
                            onClick = {
                                val uninstallIntent = Intent(
                                    Intent.ACTION_DELETE,
                                    Uri.parse("package:${app.packageName}")
                                )
                                runCatching {
                                    context.startActivity(uninstallIntent)
                                    selectedApp = null
                                }.onFailure {
                                    Toast.makeText(context, "Не удалось открыть удаление приложения", Toast.LENGTH_SHORT).show()
                                }
                            }
                        ) {
                            Text("УДАЛИТЬ", color = Red)
                        }
                    }
                    TextButton(onClick = { selectedApp = null }) { Text("ЗАКРЫТЬ", color = Mint) }
                }
            }
        )
    }

    apkReport?.let { report ->
        AlertDialog(
            onDismissRequest = { apkReport = null },
            containerColor = Panel,
            titleContentColor = White,
            textContentColor = Muted,
            title = { Text("Отчёт APK", fontWeight = FontWeight.Bold) },
            text = {
                LazyColumn(verticalArrangement = Arrangement.spacedBy(7.dp), modifier = Modifier.heightIn(max = 440.dp)) {
                    item {
                        Text(report.fileName, color = Mint, fontWeight = FontWeight.Bold, fontSize = 12.sp)
                        Text("Пакет: ${report.packageName}", fontSize = 10.sp)
                        Text("Версия: ${report.versionName} (${report.versionCode})", fontSize = 10.sp)
                        Text("Android API: min ${report.minSdk} • target ${report.targetSdk}", fontSize = 10.sp)
                        Text("Отладочная сборка: ${if (report.debuggable) "да" else "нет"}", color = if (report.debuggable) Amber else Muted, fontSize = 10.sp)
                        Text("Резервное копирование: ${if (report.allowBackup) "разрешено" else "не разрешено"}", fontSize = 10.sp)
                        Spacer(Modifier.height(8.dp))
                        Text(
                            "КРИПТОГРАФИЧЕСКАЯ ПОДПИСЬ",
                            color = White, fontWeight = FontWeight.Bold, fontSize = 10.sp
                        )
                        Text(
                            if (report.signatureVerified) "Подпись проверена" else "Подпись НЕ подтверждена",
                            color = if (report.signatureVerified) Mint else Red,
                            fontSize = 11.sp, fontWeight = FontWeight.Bold
                        )
                        Text(
                            "Схемы: ${report.signatureSchemes.joinToString().ifBlank { "не определены" }}",
                            color = Muted, fontSize = 10.sp
                        )
                        Text("Подтверждение подписи показывает целостность APK, но само по себе не означает, что разработчик заслуживает доверия.", color = Muted, fontSize = 9.sp, lineHeight = 13.sp)
                        report.signatureSignerSha256.forEach { signer ->
                            Text("SHA-256 подписанта: $signer", color = Muted, fontSize = 9.sp)
                        }
                        report.signatureIssues.forEach { issue ->
                            Text("Ошибка подписи: $issue", color = Red, fontSize = 9.sp)
                        }
                        Spacer(Modifier.height(5.dp))
                        Text("SHA-256 APK", color = White, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                        Text(report.sha256, fontSize = 9.sp)
                        Spacer(Modifier.height(7.dp))
                        Text("SHA-256 СЕРТИФИКАТА ПОДПИСИ", color = White, fontWeight = FontWeight.Bold, fontSize = 10.sp)
                        Text(if (report.certificateSha256.isBlank()) "Сертификат недоступен" else report.certificateSha256, fontSize = 9.sp)
                        Spacer(Modifier.height(8.dp))
                        Text("ЭВРИСТИЧЕСКИЕ ИНДИКАТОРЫ", color = White, fontWeight = FontWeight.Bold, fontSize = 10.sp)
                        if (report.indicators.isEmpty()) {
                            Text("Выбранные индикаторы не обнаружены. Это не подтверждает безопасность файла.", fontSize = 10.sp)
                        } else {
                            report.indicators.forEach { Text("• $it", color = Amber, fontSize = 10.sp) }
                        }
                        Spacer(Modifier.height(8.dp))
                        Text("ЭКСПОРТИРУЕМЫЕ КОМПОНЕНТЫ (${report.exportedComponents.size})", color = White, fontWeight = FontWeight.Bold, fontSize = 10.sp)
                        Text(
                            "Открытые компоненты могут быть доступны другим приложениям. Сам факт экспорта не означает уязвимость.",
                            color = Muted, fontSize = 9.sp
                        )
                        if (report.unprotectedExportedCount > 0) {
                            Text(
                                "Без явно заданного разрешения: ${report.unprotectedExportedCount}",
                                color = Amber, fontSize = 10.sp, fontWeight = FontWeight.Bold
                            )
                        }
                        if (report.exportedComponents.isEmpty()) {
                            Text("Экспортируемые компоненты не обнаружены.", color = Muted, fontSize = 9.sp)
                        } else {
                            report.exportedComponents.take(40).forEach { component ->
                                Text(
                                    "${component.type}: ${component.name}",
                                    color = White, fontSize = 9.sp
                                )
                                Text(
                                    "Защита: ${component.permission ?: "не указана"}",
                                    color = if (component.permission.isNullOrBlank()) Amber else Muted,
                                    fontSize = 8.sp
                                )
                            }
                            if (report.exportedComponents.size > 40) {
                                Text("Показаны первые 40 компонентов.", color = Muted, fontSize = 9.sp)
                            }
                        }
                        Spacer(Modifier.height(8.dp))
                        Text("ЗАПРАШИВАЕМЫЕ РАЗРЕШЕНИЯ (${report.permissions.size})", color = White, fontWeight = FontWeight.Bold, fontSize = 10.sp)
                    }
                    items(report.permissions) { permission ->
                        Text(permission, fontSize = 9.sp, color = Muted)
                    }
                    item {
                        Spacer(Modifier.height(5.dp))
                        Text("Локальный разбор манифеста и разрешений не является антивирусной сигнатурной проверкой и не доказывает, что APK безопасен или вредоносен.", fontSize = 10.sp, color = Amber)
                    }
                }
            },
            confirmButton = { TextButton(onClick = { apkReport = null }) { Text("ЗАКРЫТЬ", color = Mint) } }
        )
    }
}

@Composable
private fun HashReputationScreen(padding: PaddingValues) {
    var hash by remember { mutableStateOf("") }
    var authKey by remember { mutableStateOf("") }
    var checking by remember { mutableStateOf(false) }
    var result by remember { mutableStateOf<MalwareBazaarResult?>(null) }
    var error by remember { mutableStateOf<String?>(null) }
    var feedChecking by remember { mutableStateOf(false) }
    var feedResult by remember { mutableStateOf<ThreatFeedLookupResult?>(null) }
    var feedError by remember { mutableStateOf<String?>(null) }
    val context = LocalContext.current
    val scope = rememberCoroutineScope()

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(padding),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 22.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text("Репутация APK", color = White, fontSize = 27.sp, fontWeight = FontWeight.Bold)
            Text("Сверка SHA-256 с MalwareBazaar", color = Muted, fontSize = 11.sp)
        }
        item {
            Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("SHA-256 ФАЙЛА", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
                    Spacer(Modifier.height(7.dp))
                    OutlinedTextField(
                        value = hash,
                        onValueChange = {
                            hash = it
                            result = null
                            error = null
                            feedResult = null
                            feedError = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("64 символа SHA-256", color = Muted) },
                        singleLine = true,
                        shape = RoundedCornerShape(12.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = White, unfocusedTextColor = White,
                            focusedBorderColor = Mint, unfocusedBorderColor = Panel2,
                            cursorColor = Mint
                        )
                    )
                    Spacer(Modifier.height(13.dp))
                    Text("AUTH-KEY MALWAREBAZAAR", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
                    Spacer(Modifier.height(7.dp))
                    OutlinedTextField(
                        value = authKey,
                        onValueChange = {
                            authKey = it
                            error = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("Ключ API", color = Muted) },
                        singleLine = true,
                        visualTransformation = PasswordVisualTransformation(),
                        shape = RoundedCornerShape(12.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = White, unfocusedTextColor = White,
                            focusedBorderColor = Mint, unfocusedBorderColor = Panel2,
                            cursorColor = Mint
                        )
                    )
                    Spacer(Modifier.height(12.dp))
                    Button(
                        onClick = {
                            checking = true
                            result = null
                            error = null
                            scope.launch {
                                try {
                                    result = withContext(Dispatchers.IO) {
                                        MalwareBazaarClient.lookup(hash, authKey)
                                    }
                                } catch (exception: Exception) {
                                    error = exception.message ?: "Не удалось проверить хеш"
                                } finally {
                                    checking = false
                                }
                            }
                        },
                        enabled = !checking && hash.isNotBlank() && authKey.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(49.dp),
                        shape = RoundedCornerShape(13.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Mint, contentColor = Ink)
                    ) {
                        if (checking) {
                            CircularProgressIndicator(Modifier.size(17.dp), color = Ink, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.Fingerprint, null)
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(if (checking) "ПРОВЕРКА..." else "ПРОВЕРИТЬ SHA-256", fontWeight = FontWeight.ExtraBold, fontSize = 11.sp)
                    }
                    Spacer(Modifier.height(9.dp))
                    OutlinedButton(
                        onClick = {
                            feedChecking = true
                            feedResult = null
                            feedError = null
                            scope.launch {
                                try {
                                    feedResult = withContext(Dispatchers.IO) {
                                        SignedThreatFeedClient.lookup(
                                            context,
                                            hash,
                                            BuildConfig.VIGILANT_FEED_PUBLIC_KEY_BASE64
                                        )
                                    }
                                } catch (exception: Exception) {
                                    feedError = exception.message ?: "Не удалось проверить подписанный фид"
                                } finally {
                                    feedChecking = false
                                }
                            }
                        },
                        enabled = !feedChecking && hash.isNotBlank(),
                        modifier = Modifier.fillMaxWidth().height(47.dp),
                        shape = RoundedCornerShape(13.dp),
                        colors = ButtonDefaults.outlinedButtonColors(contentColor = Mint)
                    ) {
                        if (feedChecking) {
                            CircularProgressIndicator(Modifier.size(16.dp), color = Mint, strokeWidth = 2.dp)
                        } else {
                            Icon(Icons.Rounded.VerifiedUser, null)
                        }
                        Spacer(Modifier.width(8.dp))
                        Text(if (feedChecking) "ПРОВЕРКА ПОДПИСАННОГО ФИДА..." else "ПРОВЕРИТЬ ПОДПИСАННЫЙ ФИД", fontWeight = FontWeight.Bold, fontSize = 10.sp)
                    }
                    feedError?.let {
                        Spacer(Modifier.height(8.dp))
                        Text(it, color = Red, fontSize = 10.sp, lineHeight = 15.sp)
                    }
                    error?.let {
                        Spacer(Modifier.height(10.dp))
                        Text(it, color = Red, fontSize = 11.sp, lineHeight = 16.sp)
                    }
                }
            }
        }
        item {
            Surface(color = Panel, shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.padding(15.dp), verticalAlignment = Alignment.Top) {
                    Icon(Icons.Rounded.Lock, null, tint = Mint, modifier = Modifier.size(19.dp))
                    Spacer(Modifier.width(10.dp))
                    Text(
                        "По нажатию отправляется только SHA-256 и введённый ключ авторизации. Сам APK и его содержимое не загружаются. Ключ не сохраняется в настройках приложения и остаётся только в памяти этого экрана.",
                        color = Muted, fontSize = 10.sp, lineHeight = 15.sp
                    )
                }
            }
        }
        feedResult?.let { lookup ->
            item {
                Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        if (lookup.entry != null) {
                            Text("НАЙДЕНО В ПОДПИСАННОМ ФИДЕ", color = Red, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                            Spacer(Modifier.height(7.dp))
                            Text("Хеш присутствует в локальной базе угроз", color = White, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                            if (lookup.entry.family.isNotBlank()) Text("Семейство: ${lookup.entry.family}", color = Amber, fontSize = 12.sp)
                            if (lookup.entry.tags.isNotEmpty()) Text("Метки: ${lookup.entry.tags.joinToString()}", color = Muted, fontSize = 10.sp)
                            Text(lookup.entry.sha256, color = Muted, fontSize = 9.sp)
                        } else {
                            Text("СОВПАДЕНИЙ НЕТ", color = Mint, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.1.sp)
                            Spacer(Modifier.height(7.dp))
                            Text("Хеш не найден в подписанном фиде", color = White, fontSize = 15.sp, fontWeight = FontWeight.Bold)
                            Text("Это не доказывает безопасность файла: база может не содержать новый или неизвестный образец.", color = Amber, fontSize = 10.sp, lineHeight = 15.sp)
                        }
                        Spacer(Modifier.height(8.dp))
                        Text(
                            if (lookup.usedCache) "Источник: проверенный локальный кэш" else "Источник: свежая подписанная база",
                            color = Muted, fontSize = 10.sp
                        )
                        Text(
                            "Фид действует до: ${SimpleDateFormat("dd.MM.yyyy HH:mm", Locale.getDefault()).format(Date(lookup.expiresAtMillis))}",
                            color = Muted, fontSize = 10.sp
                        )
                    }
                }
            }
        }
        result?.let { lookup ->
            item {
                when (lookup) {
                    is MalwareBazaarResult.KnownThreat -> {
                        Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp)) {
                                Text("СОВПАДЕНИЕ В БАЗЕ", color = Red, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
                                Spacer(Modifier.height(8.dp))
                                Text("Хеш известен MalwareBazaar", color = White, fontSize = 17.sp, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(8.dp))
                                Text("SHA-256", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                                Text(lookup.sha256, color = White, fontSize = 9.sp)
                                if (lookup.malwareFamily.isNotBlank()) {
                                    Spacer(Modifier.height(8.dp))
                                    Text("Семейство: ${lookup.malwareFamily}", color = Amber, fontSize = 12.sp)
                                }
                                if (lookup.fileName.isNotBlank()) Text("Имя в базе: ${lookup.fileName}", color = Muted, fontSize = 10.sp)
                                if (lookup.firstSeen.isNotBlank()) Text("Впервые замечен: ${lookup.firstSeen}", color = Muted, fontSize = 10.sp)
                                if (lookup.tags.isNotEmpty()) Text("Метки: ${lookup.tags.joinToString()}", color = Muted, fontSize = 10.sp)
                            }
                        }
                    }
                    is MalwareBazaarResult.NotFound -> {
                        Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                            Column(Modifier.padding(16.dp)) {
                                Text("СОВПАДЕНИЕ НЕ НАЙДЕНО", color = Mint, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.2.sp)
                                Spacer(Modifier.height(8.dp))
                                Text("Хеш не найден в MalwareBazaar", color = White, fontSize = 16.sp, fontWeight = FontWeight.Bold)
                                Spacer(Modifier.height(6.dp))
                                Text("Это не означает, что файл безопасен: база содержит только известные сервису образцы.", color = Amber, fontSize = 11.sp, lineHeight = 16.sp)
                                Spacer(Modifier.height(6.dp))
                                Text(lookup.sha256, color = Muted, fontSize = 9.sp)
                            }
                        }
                    }
                }
            }
        }
        item {
            Text(
                "Проверка выполняется только после твоего нажатия. Это репутационный поиск по одному хешу, а не полное сканирование содержимого APK.",
                color = Muted, fontSize = 10.sp, lineHeight = 15.sp
            )
        }
    }
}

@Composable
private fun LinkCheckScreen(padding: PaddingValues) {
    var address by remember { mutableStateOf("") }
    var report by remember { mutableStateOf<LinkReport?>(null) }
    var error by remember { mutableStateOf<String?>(null) }

    LazyColumn(
        modifier = Modifier.fillMaxSize().padding(padding),
        contentPadding = PaddingValues(start = 20.dp, end = 20.dp, top = 22.dp, bottom = 28.dp),
        verticalArrangement = Arrangement.spacedBy(14.dp)
    ) {
        item {
            Text("Проверка ссылок", color = White, fontSize = 27.sp, fontWeight = FontWeight.Bold)
            Text("Локальный анализ адреса перед открытием", color = Muted, fontSize = 11.sp)
        }
        item {
            Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp)) {
                    Text("ВСТАВЬ ССЫЛКУ", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.3.sp)
                    Spacer(Modifier.height(9.dp))
                    OutlinedTextField(
                        value = address,
                        onValueChange = {
                            address = it
                            error = null
                        },
                        modifier = Modifier.fillMaxWidth(),
                        placeholder = { Text("https://example.com", color = Muted) },
                        singleLine = true,
                        shape = RoundedCornerShape(13.dp),
                        colors = OutlinedTextFieldDefaults.colors(
                            focusedTextColor = White,
                            unfocusedTextColor = White,
                            focusedBorderColor = Mint,
                            unfocusedBorderColor = Panel2,
                            cursorColor = Mint
                        )
                    )
                    Spacer(Modifier.height(11.dp))
                    Button(
                        onClick = {
                            try {
                                report = LinkInspector.inspect(address)
                                error = null
                            } catch (exception: IllegalArgumentException) {
                                report = null
                                error = exception.message ?: "Не удалось проверить ссылку"
                            }
                        },
                        modifier = Modifier.fillMaxWidth().height(49.dp),
                        shape = RoundedCornerShape(13.dp),
                        colors = ButtonDefaults.buttonColors(containerColor = Mint, contentColor = Ink)
                    ) {
                        Icon(Icons.Rounded.Search, null)
                        Spacer(Modifier.width(8.dp))
                        Text("ПРОВЕРИТЬ АДРЕС", fontWeight = FontWeight.ExtraBold, fontSize = 11.sp)
                    }
                    error?.let {
                        Spacer(Modifier.height(9.dp))
                        Text(it, color = Red, fontSize = 11.sp)
                    }
                }
            }
        }
        item {
            Surface(color = Panel, shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()) {
                Row(Modifier.padding(15.dp), verticalAlignment = Alignment.Top) {
                    Icon(Icons.Rounded.Info, null, tint = Mint, modifier = Modifier.size(20.dp))
                    Spacer(Modifier.width(10.dp))
                    Text(
                        "Проверка работает без интернета: ссылка не открывается и никуда не отправляется. Это эвристика, а не проверка по базе вредоносных сайтов.",
                        color = Muted, fontSize = 11.sp, lineHeight = 16.sp
                    )
                }
            }
        }
        report?.let { result ->
            item {
                val tint = when {
                    result.score >= 40 -> Red
                    result.score >= 20 -> Amber
                    else -> Mint
                }
                Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp)) {
                        Text("РЕЗУЛЬТАТ АНАЛИЗА", color = Muted, fontSize = 10.sp, fontWeight = FontWeight.Bold, letterSpacing = 1.3.sp)
                        Spacer(Modifier.height(8.dp))
                        Text(result.level, color = tint, fontWeight = FontWeight.Bold, fontSize = 17.sp)
                        Spacer(Modifier.height(5.dp))
                        Text("Локальный балл сигналов: ${result.score}/100", color = White, fontSize = 12.sp)
                        Text("Домен: ${result.host}", color = Muted, fontSize = 11.sp)
                        Spacer(Modifier.height(12.dp))
                        Text("ЧТО НАЙДЕНО", color = White, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                        Spacer(Modifier.height(6.dp))
                        if (result.indicators.isEmpty()) {
                            Text(
                                "По текущим правилам явные признаки не найдены. Это не означает, что сайт безопасен.",
                                color = Muted, fontSize = 11.sp, lineHeight = 16.sp
                            )
                        } else {
                            result.indicators.forEach { indicator ->
                                Row(verticalAlignment = Alignment.Top, modifier = Modifier.padding(vertical = 3.dp)) {
                                    Icon(Icons.Rounded.WarningAmber, null, tint = Amber, modifier = Modifier.size(16.dp))
                                    Spacer(Modifier.width(8.dp))
                                    Text(indicator, color = White, fontSize = 11.sp, lineHeight = 16.sp)
                                }
                            }
                        }
                    }
                }
            }
            item {
                Text(
                    "Не открывай неизвестные ссылки только потому, что балл низкий. Для полноценной репутационной проверки нужна актуальная база угроз — в этой версии она ещё не подключена.",
                    color = Amber, fontSize = 10.sp, lineHeight = 15.sp
                )
            }
        }
    }
}

@Composable
private fun LogScreen(padding: PaddingValues, history: List<ScanRecord>) {
    Column(Modifier.fillMaxSize().padding(padding).padding(horizontal = 20.dp)) {
        Spacer(Modifier.height(22.dp))
        Text("Журнал", color = White, fontSize = 27.sp, fontWeight = FontWeight.Bold)
        Text("Сохранённые результаты сканирования", color = Muted, fontSize = 12.sp)
        Spacer(Modifier.height(20.dp))
        if (history.isEmpty()) {
            EmptyState("История пуста", "После первого сканирования запись сохранится на устройстве.")
        } else {
            LazyColumn(verticalArrangement = Arrangement.spacedBy(10.dp), contentPadding = PaddingValues(bottom = 24.dp)) {
                items(history) { record ->
                    Surface(color = Panel, shape = RoundedCornerShape(16.dp), modifier = Modifier.fillMaxWidth()) {
                        Column(Modifier.padding(15.dp)) {
                            Row(verticalAlignment = Alignment.CenterVertically) {
                                Icon(Icons.Rounded.History, null, tint = Mint)
                                Spacer(Modifier.width(10.dp))
                                Column(Modifier.weight(1f)) {
                                    Text("Проверка приложений", color = White, fontWeight = FontWeight.Bold, fontSize = 13.sp)
                                    Text(SimpleDateFormat("dd.MM.yyyy • HH:mm", Locale.getDefault()).format(Date(record.timestamp)), color = Muted, fontSize = 10.sp)
                                }
                                Text("${record.checkedApps} apps", color = Mint, fontWeight = FontWeight.Bold, fontSize = 11.sp)
                            }
                            Spacer(Modifier.height(12.dp))
                            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                                HistoryPill("Внимание: ${record.attentionCount}", Amber)
                                HistoryPill("Высокий риск: ${record.highRiskCount}", Red)
                            }
                        }
                    }
                }
            }
        }
    }
}

@Composable
private fun HistoryPill(label: String, tint: Color) {
    Surface(color = Panel2, shape = RoundedCornerShape(9.dp)) {
        Text(label, color = tint, fontSize = 9.sp, fontWeight = FontWeight.Bold, modifier = Modifier.padding(horizontal = 9.dp, vertical = 6.dp))
    }
}

@Composable
private fun SettingsScreen(
    padding: PaddingValues,
    autoScan: Boolean,
    backgroundScanEnabled: Boolean,
    onAutoScanChange: (Boolean) -> Unit,
    onBackgroundScanChange: (Boolean) -> Unit
) {
    val appContext = LocalContext.current
    Column(Modifier.fillMaxSize().padding(padding).padding(20.dp)) {
        Spacer(Modifier.height(22.dp))
        Text("Настройки", color = White, fontSize = 27.sp, fontWeight = FontWeight.Bold)
        Text("Параметры безопасности", color = Muted, fontSize = 12.sp)
        Spacer(Modifier.height(20.dp))
        SettingRow("Версия приложения", BuildConfig.VERSION_NAME, Icons.Rounded.Info)
        SettingRow("Режим анализа", "Все установленные пакеты и разрешения", Icons.Rounded.Tune)
        SettingRow("Проверка ссылок", "Локально, без отправки адресов", Icons.Rounded.WifiOff)
        SettingRow("Репутация APK", "SHA-256 lookup через MalwareBazaar", Icons.Rounded.Fingerprint)
        SettingRow("Подписанный фид", "ECDSA-подпись и проверка срока действия", Icons.Rounded.VerifiedUser)
        SettingRow("Конфиденциальность", "Результаты остаются на устройстве", Icons.Rounded.Lock)
        Surface(color = Panel, shape = RoundedCornerShape(15.dp), modifier = Modifier.fillMaxWidth().padding(bottom = 9.dp)) {
            Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Autorenew, null, tint = Mint)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text("Автопроверка при запуске", color = White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    Text("Проверять установленные приложения при открытии VIGILANT", color = Muted, fontSize = 10.sp)
                }
                Switch(checked = autoScan, onCheckedChange = onAutoScanChange, colors = SwitchDefaults.colors(checkedThumbColor = Ink, checkedTrackColor = Mint))
            }
        }
        Surface(color = Panel, shape = RoundedCornerShape(15.dp), modifier = Modifier.fillMaxWidth().padding(bottom = 9.dp)) {
            Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
                Icon(Icons.Rounded.Schedule, null, tint = Mint)
                Spacer(Modifier.width(12.dp))
                Column(Modifier.weight(1f)) {
                    Text("Фоновая проверка", color = White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                    Text("Примерно раз в 24 часа, когда батарея не разряжена. Без постоянной службы.", color = Muted, fontSize = 10.sp, lineHeight = 14.sp)
                }
                Switch(
                    checked = backgroundScanEnabled,
                    onCheckedChange = onBackgroundScanChange,
                    colors = SwitchDefaults.colors(checkedThumbColor = Ink, checkedTrackColor = Mint)
                )
            }
        }
        Surface(color = Panel, shape = RoundedCornerShape(15.dp), modifier = Modifier.fillMaxWidth().padding(bottom = 9.dp)) {
            Column(Modifier.padding(15.dp)) {
                Row(verticalAlignment = Alignment.CenterVertically) {
                    Icon(Icons.Rounded.Security, null, tint = Mint)
                    Spacer(Modifier.width(12.dp))
                    Column {
                        Text("Системная безопасность Android", color = White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                        Text("Открыть встроенные настройки защиты", color = Muted, fontSize = 10.sp)
                    }
                }
                Spacer(Modifier.height(12.dp))
                OutlinedButton(
                    onClick = { runCatching { appContext.startActivity(Intent(Settings.ACTION_SECURITY_SETTINGS).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) } },
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(11.dp)
                ) {
                    Icon(Icons.Rounded.OpenInNew, null, tint = Mint)
                    Spacer(Modifier.width(8.dp))
                    Text("ОТКРЫТЬ НАСТРОЙКИ ANDROID", color = Mint, fontSize = 10.sp, fontWeight = FontWeight.Bold)
                }
            }
        }
        Spacer(Modifier.height(12.dp))
        Text("VIGILANT — отдельный центр проверки, а не системная служба защиты. Android не предоставляет сторонним приложениям роль антивируса с полным контролем устройства. Встроенную защиту Google Play Protect рекомендуется оставить включённой.", color = Muted, fontSize = 11.sp, lineHeight = 17.sp)
    }
}

@Composable
private fun SettingRow(title: String, subtitle: String, icon: androidx.compose.ui.graphics.vector.ImageVector) {
    Surface(color = Panel, shape = RoundedCornerShape(15.dp), modifier = Modifier.fillMaxWidth().padding(bottom = 9.dp)) {
        Row(Modifier.padding(15.dp), verticalAlignment = Alignment.CenterVertically) {
            Icon(icon, null, tint = Mint)
            Spacer(Modifier.width(12.dp))
            Column {
                Text(title, color = White, fontWeight = FontWeight.SemiBold, fontSize = 13.sp)
                Text(subtitle, color = Muted, fontSize = 10.sp)
            }
        }
    }
}

@Composable
private fun EmptyState(title: String, description: String) {
    Surface(color = Panel, shape = RoundedCornerShape(18.dp), modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(22.dp), horizontalAlignment = Alignment.CenterHorizontally) {
            Icon(Icons.Rounded.Security, null, tint = Mint, modifier = Modifier.size(34.dp))
            Spacer(Modifier.height(12.dp))
            Text(title, color = White, fontWeight = FontWeight.Bold)
            Spacer(Modifier.height(5.dp))
            Text(description, color = Muted, fontSize = 11.sp, lineHeight = 16.sp)
        }
    }
}
