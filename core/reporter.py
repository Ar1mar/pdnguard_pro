# core/reporter.py
import pandas as pd
import pdfkit
from jinja2 import Template

class ReportGenerator:
    def __init__(self):
        self.html_template = """
        <!DOCTYPE html>
        <html>
        <head>
            <title>Отчет PDnGuard</title>
            <style>
                body { font-family: Arial; margin: 20px; }
                .critical { color: red; }
                .high { color: orange; }
                table { border-collapse: collapse; width: 100%; }
                th, td { border: 1px solid #ddd; padding: 8px; }
            </style>
        </head>
        <body>
            <h1>Отчет безопасности ПДн</h1>
            <p>Дата: {{date}}</p>
            <p>Уровень риска: <span class="{{risk_level}}">{{risk_level}}</span></p>
            
            <h2>Найденные угрозы</h2>
            <table>
                <tr><th>Код</th><th>Описание</th><th>Уровень</th><th>Рекомендации</th></tr>
                {% for threat in threats %}
                <tr>
                    <td>{{threat.code}}</td>
                    <td>{{threat.description}}</td>
                    <td class="{{threat.level}}">{{threat.level}}</td>
                    <td>{{threat.solution}}</td>
                </tr>
                {% endfor %}
            </table>
        </body>
        </html>
        """
    
    def generate_pdf(self, scan_result, filename):
        """Генерация PDF отчета"""
        template = Template(self.html_template)
        html = template.render(
            date=datetime.now().strftime("%Y-%m-%d"),
            risk_level=scan_result.level.lower(),
            threats=scan_result.threats
        )
        
        pdfkit.from_string(html, filename)
    
    def generate_excel(self, scan_result, filename):
        """Генерация Excel отчета"""
        df = pd.DataFrame(scan_result.threats)
        df.to_excel(filename, index=False)