# gui/main_window.py
from PyQt6.QtWidgets import (
    QMainWindow, QVBoxLayout, QWidget,
    QPushButton, QLabel, QLineEdit,
    QTextEdit, QProgressBar, QMessageBox
)
from PyQt6.QtCore import Qt, QTimer
from core.scanner_thread import ScannerThread
from core.risk_engine import RiskEngine
from core.reporter import ReportGenerator
import os

class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("PDnGuard - Оценка безопасности ПДн")
        self.resize(900, 700)
        self.scanner = None
        
        self._setup_ui()
        self._connect_signals()
        
        # Таймер для обновления прогресса
        self.progress_timer = QTimer()
        self.progress_timer.timeout.connect(self._update_progress)
        self.current_progress = 0

    def _setup_ui(self):
        """Инициализация интерфейса"""
        central_widget = QWidget()
        layout = QVBoxLayout()
        
        # Поле ввода
        self.target_input = QLineEdit()
        self.target_input.setPlaceholderText("example.com или 192.168.1.1")
        
        # Кнопки
        btn_layout = QVBoxLayout()
        self.scan_btn = QPushButton("Начать сканирование")
        self.stop_btn = QPushButton("Остановить")
        self.stop_btn.setEnabled(False)
        btn_layout.addWidget(self.scan_btn)
        btn_layout.addWidget(self.stop_btn)
        
        # Прогресс-бар
        self.progress_bar = QProgressBar()
        self.progress_bar.setRange(0, 100)
        
        # Лог
        self.log_output = QTextEdit()
        self.log_output.setReadOnly(True)
        self.log_output.setStyleSheet("font-family: Consolas; font-size: 10pt;")
        
        layout.addWidget(QLabel("Цель сканирования:"))
        layout.addWidget(self.target_input)
        layout.addLayout(btn_layout)
        layout.addWidget(self.progress_bar)
        layout.addWidget(self.log_output)
        
        central_widget.setLayout(layout)
        self.setCentralWidget(central_widget)

    def _connect_signals(self):
        """Подключение сигналов"""
        self.scan_btn.clicked.connect(self.start_scan)
        self.stop_btn.clicked.connect(self.stop_scan)

    def start_scan(self):
        """Запуск сканирования"""
        target = self.target_input.text().strip()
        if not target:
            QMessageBox.warning(self, "Ошибка", "Введите домен или IP-адрес")
            return
        
        # Подготовка UI
        self._reset_ui()
        self.log_output.append(f"Начато сканирование {target}...\n")
        self.scan_btn.setEnabled(False)
        self.stop_btn.setEnabled(True)
        self.target_input.setReadOnly(True)
        self.current_progress = 0
        self.progress_timer.start(100)  # Обновление прогресса каждые 100 мс
        
        # Запуск сканера в отдельном потоке
        self.scanner = ScannerThread(target)
        self.scanner.progress_signal.connect(self._handle_progress)
        self.scanner.result_signal.connect(self._handle_results)
        self.scanner.error_signal.connect(self._handle_error)
        self.scanner.start()

    def stop_scan(self):
        """Остановка сканирования"""
        if self.scanner:
            self.scanner.stop()
            self.log_output.append("\nСканирование остановлено пользователем")
        self._reset_ui()

    def _handle_progress(self, message):
        """Обработка сообщений о прогрессе"""
        self.log_output.append(f"> {message}")
        self.current_progress = min(self.current_progress + 10, 90)

    def _handle_results(self, results):
        """Обработка результатов сканирования"""
        self.current_progress = 100
        self.progress_timer.stop()
        
        self.log_output.append("\n=== РЕЗУЛЬТАТЫ ===")
        self.log_output.append(f"Открытые порты: {results.get('open_ports', [])}")
        
        if 'web_vulnerabilities' in results:
            self.log_output.append("\nВеб-уязвимости:")
            for vuln in results['web_vulnerabilities']:
                self.log_output.append(f"• {vuln}")
        
        # Оценка рисков
        risk_engine = RiskEngine()
        threats = self._detect_threats(results)
        risk_result = risk_engine.calculate(threats)
        
        self.log_output.append("\nОЦЕНКА РИСКОВ:")
        self.log_output.append(f"Уровень: {risk_result.level}")
        self.log_output.append(f"Баллы: {risk_result.score}")
        
        # Генерация отчета
        report_file = f"report_{results['target']}.pdf"
        reporter = ReportGenerator()
        reporter.generate_pdf(risk_result, report_file)
        
        self.log_output.append(f"\nОтчет сохранен: {os.path.abspath(report_file)}")
        self._reset_ui()

    def _handle_error(self, error):
        """Обработка ошибок"""
        self.progress_timer.stop()
        self.log_output.append(f"\nОШИБКА: {error}")
        self._reset_ui()

    def _update_progress(self):
        """Плавное заполнение прогресс-бара"""
        if self.current_progress < self.progress_bar.value() - 5:
            self.current_progress = self.progress_bar.value() - 5
        else:
            self.current_progress = min(self.current_progress + 1, 100)
        self.progress_bar.setValue(self.current_progress)

    def _detect_threats(self, scan_results):
        """Определение угроз на основе результатов сканирования"""
        threats = []
        
        # Пример логики определения угроз
        if 3389 in scan_results.get('open_ports', []):
            threats.append("УБПД.03")  # RDP без защиты
            
        if 'web_vulnerabilities' in scan_results:
            if any("SQL-инъекция" in vuln for vuln in scan_results['web_vulnerabilities']):
                threats.append("УБПД.07")
                
        return threats or ["УБПД.01"]  # Минимальная угроза по умолчанию

    def _reset_ui(self):
        """Сброс интерфейса после сканирования"""
        self.scan_btn.setEnabled(True)
        self.stop_btn.setEnabled(False)
        self.target_input.setReadOnly(False)
        self.progress_bar.setValue(0)
        if self.scanner:
            self.scanner = None