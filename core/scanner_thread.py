# core/scanner_thread.py
from PyQt6.QtCore import QThread, pyqtSignal
import nmap
import requests
from bs4 import BeautifulSoup
import socket

class ScannerThread(QThread):
    progress_signal = pyqtSignal(str)
    result_signal = pyqtSignal(dict)
    error_signal = pyqtSignal(str)

    def __init__(self, target):
        super().__init__()
        self.target = target
        self._is_running = True

    def run(self):
        try:
            result = {'target': self.target}
            
            # 1. Проверка доступности
            self.progress_signal.emit("Проверка доступности хоста...")
            if not self._is_host_alive():
                raise ConnectionError("Хост не отвечает")

            # 2. Сканирование портов
            self.progress_signal.emit("Сканирование сети...")
            result.update(self._scan_ports())

            # 3. Проверка веб-уязвимостей
            if result.get('http_port') or result.get('https_port'):
                self.progress_signal.emit("Анализ веб-приложения...")
                result.update(self._check_web_vulns(result))

            self.result_signal.emit(result)

        except Exception as e:
            self.error_signal.emit(f"Ошибка: {str(e)}")

    def _is_host_alive(self):
        try:
            socket.setdefaulttimeout(3)
            socket.socket().connect((self.target, 80))
            return True
        except:
            return False

    def _scan_ports(self):
        """Быстрое сканирование основных портов"""
        try:
            nm = nmap.PortScanner()
            nm.scan(self.target, arguments='-T4 -F --open')  # Быстрое сканирование
            
            open_ports = []
            http_port = None
            https_port = None
            
            for proto in nm[self.target].all_protocols():
                for port in nm[self.target][proto].keys():
                    open_ports.append(port)
                    if port == 80:
                        http_port = port
                    elif port == 443:
                        https_port = port
            
            return {
                'open_ports': open_ports,
                'http_port': http_port,
                'https_port': https_port,
                'os_guess': nm[self.target].get('osmatch', [{}])[0].get('name', 'Не определено')
            }
        except Exception as e:
            raise Exception(f"Ошибка сканирования портов: {str(e)}")

    def _check_web_vulns(self, scan_data):
        """Проверка базовых веб-уязвимостей"""
        vulns = []
        protocols = []
        
        if scan_data.get('http_port'):
            protocols.append(('http', scan_data['http_port']))
        if scan_data.get('https_port'):
            protocols.append(('https', scan_data['https_port']))
        
        for protocol, port in protocols:
            try:
                url = f"{protocol}://{self.target}:{port}"
                self.progress_signal.emit(f"Проверка {url}...")
                
                # Проверка security headers
                response = requests.get(url, timeout=10, verify=False)
                security_headers = [
                    'X-Frame-Options',
                    'Content-Security-Policy',
                    'Strict-Transport-Security'
                ]
                
                for header in security_headers:
                    if header not in response.headers:
                        vulns.append(f"Отсутствует заголовок {header} ({protocol})")
                
                # Проверка на SQL-инъекции
                test_url = f"{url}/?id=1'"
                test_response = requests.get(test_url, timeout=5, verify=False)
                if "error" in test_response.text.lower():
                    vulns.append(f"Возможна SQL-инъекция ({protocol})")
                        
            except Exception as e:
                vulns.append(f"Ошибка проверки {protocol}: {str(e)}")
        
        return {'web_vulnerabilities': vulns}

    def stop(self):
        self._is_running = False
        self.terminate()