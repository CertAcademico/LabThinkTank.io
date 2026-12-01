/**
 * Sesión de clase de cada reto ORION (1–10). Estructura fija:
 *   Parte 1 · Explicación (60 min): agenda, conceptos con ejemplo sobre el dataset y demostración guiada.
 *   Parte 2 · Acciones del grupo ORION: las tareas del objetivo del reto (backend/db.py), cada una
 *            con el "cómo" y el criterio de calificación que alimenta.
 * Si cambia el objetivo o los criterios de un reto en el backend, actualice aquí sus `actions`.
 * No incluye respuestas: este archivo llega al navegador de los estudiantes.
 */

export interface Concept { t: string; d: string; ej: string }
export interface Action { task: string; how: string; crit: string; role?: 'AD' | 'CS' | 'CD' | 'ML' }

export interface Session {
  agenda: { min: number; step: string }[]   // suma exactamente 60 min: solo explicación, sin trabajo práctico
  concepts: Concept[]
  demo: { caption: string; code: string }    // técnica de pandas que destraba el reto (no la solución)
  actions: Action[]                          // = objetivo del reto, en el mismo orden
  deliverable: string
}

export const ROLE_LABEL: Record<NonNullable<Action['role']>, string> = {
  AD: 'Analista de Datos', CS: 'Ciberseguridad', CD: 'Ciencia de Datos', ML: 'Machine Learning',
}

export const SESSIONS: Record<number, Session> = {
  1: {
    agenda: [
      { min: 5, step: 'Apertura: escenario del CSIRT y PIR-1.' },
      { min: 25, step: 'Conceptos: IOC vs. IoA, C2, movimiento lateral, exfiltración y Modelo de Diamante.' },
      { min: 10, step: 'Metodologías: ATT&CK y Pirámide del Dolor aplicadas a un flujo de red.' },
      { min: 10, step: 'Dossier del dataset y demostración: ordenar y separar interno/externo.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones del grupo.' },
    ],
    concepts: [
      { t: 'IOC vs. IoA', d: 'El IOC es un rastro estático (IP, hash, dominio). El IoA es una conducta: lo que el adversario hace.',
        ej: '185.220.101.47 es un IOC; "un host interno abre SMB, RDP y WinRM hacia otros hosts a las 2 a. m." es un IoA.' },
      { t: 'Comando y control (C2)', d: 'Canal por el que el atacante da órdenes al equipo comprometido; suele esconderse en HTTPS (T1071.001).',
        ej: 'Conexiones desde una IP pública de RU hacia 10.0.0.24 por el puerto 443.' },
      { t: 'Movimiento lateral', d: 'Uso de servicios legítimos (SMB 445, RDP 3389, SSH 22, WinRM 5985) para saltar entre equipos internos.',
        ej: 'Filas con src_ip y dst_ip que empiezan por 10. y puertos de administración.' },
      { t: 'Exfiltración por C2 (T1041)', d: 'Salida de datos hacia infraestructura del adversario; se cuantifica con el volumen de bytes.',
        ej: 'Solo cuentan los eventos salientes hacia el destino de exfiltración, no todo el tráfico.' },
      { t: 'Modelo de Diamante', d: 'Todo evento une Adversario, Infraestructura, Capacidad y Víctima. Pivotar por un vértice revela los demás.',
        ej: 'Desde la IP de C2 se llega a la víctima interna y, de ahí, al servidor de exfiltración.' },
    ],
    demo: {
      caption: 'Ordenar cronológicamente y marcar qué extremos son internos (10.x).',
      code: `df = challenge_df.sort_values('timestamp').copy()
df['src_int'] = df['src_ip'].str.startswith('10.')
df['dst_int'] = df['dst_ip'].str.startswith('10.')
df[['timestamp', 'src_ip', 'dst_ip', 'port', 'bytes', 'mitre']]`,
    },
    actions: [
      { task: 'Filtrar los eventos con threat_actor = "APT28" y evaluar si la atribución del sensor se sostiene.',
        how: 'challenge_df[challenge_df.threat_actor == "APT28"]; descarte el ruido (mitre vacío, actor "Unknown").', crit: 'Análisis técnico (40 %)' },
      { task: 'Identificar las IP únicas de C2.', how: 'IP externas (no 10.x) que contactan hosts propios; use .unique().', crit: 'Análisis técnico (40 %)' },
      { task: 'Calcular los bytes totales exfiltrados.', how: 'Sume bytes solo de los eventos de exfiltración (T1041) hacia el destino externo.', crit: 'Análisis técnico (40 %)' },
      { task: 'Graficar las técnicas MITRE ATT&CK por frecuencia.', how: 'value_counts() sobre mitre y gráfico de barras con título y ejes rotulados.', crit: 'Visualizaciones (30 %) · Mapeo MITRE (30 %)' },
      { task: 'Construir el timeline de fases del ataque.', how: 'Ordene por timestamp y asigne a cada técnica su táctica (C2 → lateral → exfiltración).', crit: 'Mapeo MITRE (30 %) · Visualizaciones (30 %)' },
    ],
    deliverable: 'SITREP en Notas para el docente (formato BLUF): responde PIR-1, lista de IOC, timeline y técnicas ATT&CK.',
  },

  2: {
    agenda: [
      { min: 5, step: 'Apertura: la nota de rescate y las preguntas que haría el comandante (PIR-2).' },
      { min: 25, step: 'Conceptos: RaaS, Cyber Kill Chain, paciente cero, dwell time y doble extorsión.' },
      { min: 10, step: 'Metodologías: Kill Chain vs. tácticas ATT&CK y contramedidas D3FEND.' },
      { min: 10, step: 'Dossier del dataset y demostración: convertir y ordenar el tiempo.' },
      { min: 10, step: 'Discusión: ¿dónde se pudo romper la cadena? Presentación de las acciones.' },
    ],
    concepts: [
      { t: 'Ransomware-as-a-Service', d: 'Desarrolladores alquilan el malware a afiliados que ejecutan la intrusión: cambian los operadores, se repiten las TTP.',
        ej: 'LockBit 3.0: el mismo patrón de LSASS, Pass-the-Hash y borrado de copias aparece en afiliados distintos.' },
      { t: 'Cyber Kill Chain', d: 'Reconocimiento → Armado → Entrega → Explotación → Instalación → C2 → Acciones sobre el objetivo.',
        ej: 'La columna phase usa tácticas ATT&CK; el reto pide traducirlas a las 7 fases o a ATT&CK y justificar el mapeo.' },
      { t: 'Paciente cero', d: 'Primer host comprometido: define el vector de entrada y el primer control que falló.',
        ej: 'El primer evento por timestamp indica host, técnica e IOC del acceso inicial.' },
      { t: 'Dwell time', d: 'Tiempo entre la intrusión y el impacto: es la ventana que tuvo la defensa para reaccionar.',
        ej: 'Diferencia entre el primer evento y el primer T1486 (cifrado), en minutos.' },
      { t: 'Doble extorsión y punto de ruptura', d: 'Exfiltrar (T1048) antes de cifrar (T1486). Cada fase es una oportunidad de corte: correo, macros, LSASS, backups inmutables.',
        ej: 'El ataque a BACKUP-SRV (T1490) ocurre antes del cifrado: sin backups no hay recuperación.' },
    ],
    demo: {
      caption: 'Pasar timestamp a fecha real y ver qué hosts toca cada fase, en orden.',
      code: `df = challenge_df.copy()
df['timestamp'] = pd.to_datetime(df['timestamp'])
df = df.sort_values('timestamp')
df.groupby('phase', sort=False)['host'].unique()`,
    },
    actions: [
      { task: 'Ordenar los eventos por timestamp y agruparlos por fase del ataque.', how: 'pd.to_datetime + sort_values; groupby("phase", sort=False) para no romper la secuencia.', crit: 'Kill chain completo (35 %)' },
      { task: 'Identificar el host de entrada inicial (Patient Zero).', how: 'Primer evento cronológico: host, técnica y IOC.', crit: 'Identificación Patient Zero (25 %)' },
      { task: 'Mapear la ruta de movimiento lateral.', how: 'Secuencia de hosts distintos en orden temporal (host → host) con la técnica de cada salto.', crit: 'Kill chain completo (35 %)' },
      { task: 'Crear el diagrama de Kill Chain (Cyber Kill Chain o ATT&CK).', how: 'Gráfico de línea de tiempo o barras por fase con su evidencia.', crit: 'Visualizaciones (25 %)' },
      { task: 'Calcular el tiempo total desde la intrusión hasta el cifrado.', how: 'Primer T1486 menos primer evento; exprese en horas y minutos.', crit: 'Kill chain completo (35 %)' },
      { task: 'Proponer recomendaciones de mitigación priorizadas.', how: 'Una contramedida por fase, vinculada a la técnica concreta que habría cortado.', crit: 'Recomendaciones de mitigación (15 %)' },
    ],
    deliverable: 'Reconstrucción de kill chain + tiempo hasta el cifrado + recomendaciones priorizadas en Notas (BLUF que responde PIR-2).',
  },

  3: {
    agenda: [
      { min: 10, step: 'Apertura: votación "legítimo o malicioso" sobre 5 dominios y por qué (PIR-3).' },
      { min: 25, step: 'Conceptos: técnicas de suplantación, feature engineering, clase negativa, métricas y sobreajuste.' },
      { min: 10, step: 'Metodologías: CRISP-DM aplicado a CTI y pivote por hosting (Diamante).' },
      { min: 10, step: 'Dossier del dataset y demostración: features a partir del dominio.' },
      { min: 5, step: 'Discusión guiada y presentación de las acciones del grupo.' },
    ],
    concepts: [
      { t: 'Infraestructura de phishing', d: 'Typosquatting, homoglifos y lookalikes imitan marcas reales para robar credenciales.',
        ej: 'Dominios que combinan una marca (paypal, office365) con palabras de urgencia y TLD baratos.' },
      { t: 'Feature engineering', d: 'Traducir la intuición del analista ("parece falso") a números que un modelo entiende.',
        ej: 'Longitud, número de guiones, TLD sospechoso, días desde registered, confidence.' },
      { t: 'Clase negativa', d: 'Un clasificador necesita ejemplos de ambas clases. El dataset trae solo maliciosos: hay que construir la clase legítima.',
        ej: 'Agregar dominios reales (microsoft.com, paypal.com, dhl.com) o etiquetar por status/confidence, y documentarlo.' },
      { t: 'Métricas de evaluación', d: 'Accuracy no basta: precision (cuántas alertas son reales) y recall (cuántos phishing se detectan); F1 resume ambas.',
        ej: 'Un falso negativo deja pasar un phishing; un falso positivo bloquea un correo legítimo. ¿Cuál cuesta más al mando?' },
      { t: 'Sobreajuste y explicabilidad', d: 'Con pocos datos un 100 % es sospechoso; la importancia de variables dice por qué decide el modelo.',
        ej: 'Use validación cruzada y reporte las 3 features con mayor feature_importances_.' },
    ],
    demo: {
      caption: 'Convertir el dominio en variables numéricas.',
      code: `df = challenge_df.copy()
df['largo'] = df['domain'].str.len()
df['guiones'] = df['domain'].str.count('-')
df['tld'] = df['domain'].str.split('.').str[-1]
df['dias'] = (pd.Timestamp('2024-03-31') - pd.to_datetime(df['registered'])).dt.days`,
    },
    actions: [
      { task: 'Crear las features: longitud, guiones, TLD sospechoso, antigüedad (registered) y confidence.', how: 'Operaciones .str de pandas; TLD sospechoso como 0/1 (xyz, info, biz, cloud…).', crit: 'Feature engineering (30 %)' },
      { task: 'Entrenar un clasificador (Random Forest o Logistic Regression).', how: 'Construya y declare la clase legítima; train_test_split estratificado o validación cruzada.', crit: 'Accuracy del modelo ≥ 75 % (30 %)' },
      { task: 'Evaluar con accuracy, precision, recall y F1.', how: 'classification_report de sklearn; comente qué error es más grave.', crit: 'Accuracy del modelo ≥ 75 % (30 %)' },
      { task: 'Identificar los 3 features más importantes.', how: 'feature_importances_ (RF) o coeficientes (LR), ordenados y graficados.', crit: 'Feature engineering (30 %) · Visualizaciones (20 %)' },
      { task: 'Visualizar la matriz de confusión.', how: 'confusion_matrix + heatmap con etiquetas legítimo/malicioso.', crit: 'Visualizaciones (20 %)' },
      { task: 'Entregar código limpio y comentado.', how: 'Celdas en orden, nombres claros y un comentario por decisión (sobre todo la clase negativa).', crit: 'Código limpio y comentado (20 %)' },
    ],
    deliverable: 'Modelo evaluado + 3 características más explicativas + matriz de confusión + nota sobre cómo se construyó la clase legítima.',
  },

  4: {
    agenda: [
      { min: 5, step: 'Apertura: "esta noche solo puede cargar 5 reglas de bloqueo" (PIR-1).' },
      { min: 25, step: 'Conceptos: calidad del dato, Admiralty, puntaje de riesgo, vida útil del IOC y reporte BLUF.' },
      { min: 10, step: 'Metodologías: ciclo de inteligencia y Pirámide del Dolor para elegir qué bloquear.' },
      { min: 10, step: 'Dossier del dataset y demostración: severidad textual → numérica.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones del grupo.' },
    ],
    concepts: [
      { t: 'Calidad del dato', d: 'Un feed sin depurar produce bloqueos erróneos: nulos, tipos inconsistentes y valores como "Unknown".',
        ej: 'country = "Unknown" no es un país: trátelo como dato faltante.' },
      { t: 'Código Admiralty', d: 'Separa la fiabilidad de la fuente (A–F) de la credibilidad del dato (1–6).',
        ej: 'La fuente (OTX, AbuseIPDB) ≈ fiabilidad; la columna confidence ≈ credibilidad.' },
      { t: 'Puntaje de riesgo', d: 'Riesgo = severidad × confianza (× relevancia). La fórmula importa menos que justificar la escala.',
        ej: 'critical=4, high=3, medium=2, low=1; score = sev × confidence / 100.' },
      { t: 'Vida útil del IOC', d: 'Las IP y dominios caducan; un IOC viejo puede bloquear a un tercero inocente.',
        ej: 'first_seen permite penalizar indicadores antiguos.' },
      { t: 'Reporte ejecutivo BLUF', d: 'La conclusión va en la primera línea: qué bloquear hoy y por qué.',
        ej: '"Bloquear de inmediato 5 IOC críticos de APT28 y LockBit (confianza ≥ 80)…"' },
    ],
    demo: {
      caption: 'Ordenar severity por gravedad y no alfabéticamente.',
      code: `sev = {'low': 1, 'medium': 2, 'high': 3, 'critical': 4}
df = challenge_df.copy()
df['sev_n'] = df['severity'].str.lower().map(sev)
df['country'] = df['country'].replace('Unknown', pd.NA)
df.sort_values('sev_n', ascending=False).head()`,
    },
    actions: [
      { task: 'Limpiar el dataset: manejar nulos y normalizar los tipos de IOC.', how: 'isna().sum(), str.strip()/lower(), "Unknown" → nulo.', crit: 'Limpieza de datos (20 %)' },
      { task: 'Crear una puntuación de riesgo combinando severity + confidence.', how: 'Severidad numérica × confianza; documente la escala.', crit: 'Score de riesgo correcto (30 %)' },
      { task: 'Clasificar los IOC en Crítico / Alto / Medio / Bajo.', how: 'pd.cut sobre el puntaje con umbrales explicados.', crit: 'Score de riesgo correcto (30 %)' },
      { task: 'Agrupar por threat_actor y calcular la distribución.', how: 'groupby("threat_actor") con conteo y puntaje medio.', crit: 'Visualizaciones informativas (30 %)' },
      { task: 'Graficar: Top 5 threat actors, distribución por país e IOC por tipo.', how: 'Tres gráficos con título; excluya "Unknown" del gráfico por país.', crit: 'Visualizaciones informativas (30 %)' },
      { task: 'Redactar el reporte ejecutivo en Notas para el docente.', how: 'BLUF con el top 5 a bloquear hoy y la justificación de la fórmula.', crit: 'Reporte ejecutivo en notas (20 %)' },
    ],
    deliverable: 'Lista priorizada de IOC con puntaje explicado + 3 gráficas + reporte ejecutivo BLUF.',
  },

  5: {
    agenda: [
      { min: 5, step: 'Apertura: las 10 muestras del laboratorio forense (PIR-2).' },
      { min: 25, step: 'Conceptos: familia vs. actor, ecosistema criminal, C2, persistencia/evasión y datos multivalor.' },
      { min: 10, step: 'Metodologías: ATT&CK por muestra, Diamante (infraestructura compartida) y Pirámide del Dolor.' },
      { min: 10, step: 'Dossier del dataset y demostración: explode() sobre columnas multivalor.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones del grupo.' },
    ],
    concepts: [
      { t: 'Familia vs. actor', d: 'La familia es el arma; el actor es quien la usa. AgentTesla lo usan muchos grupos; Emotet lo operaba TA542.',
        ej: 'Agrupar por family perfila capacidades, no atribuye a un actor estatal.' },
      { t: 'Ecosistema criminal', d: 'Las familias forman una cadena de suministro: un loader entrega, una herramienta de post-explotación se mueve y un ransomware cifra.',
        ej: 'Emotet → Cobalt Strike → LockBit; Mimikatz roba credenciales en el medio.' },
      { t: 'Infraestructura de C2', d: 'Dominios e IP a los que llama la muestra: son los IOC de red que se bloquean.',
        ej: 'c2_domain que imita marcas (update-microsoft-cdn.com) y c2_ip repetidas entre familias.' },
      { t: 'Persistencia y evasión', d: 'Cómo sobrevive al reinicio (Run keys, tareas, servicios) y cómo se esconde (process hollowing, AMSI bypass).',
        ej: 'persistence vacía significa "no observada", no "sin persistencia".' },
      { t: 'Datos multivalor', d: 'Varias técnicas o capacidades en una celda separadas por comas: hay que separarlas antes de contar.',
        ej: 'str.split(",") + explode() convierte una fila en una fila por técnica.' },
    ],
    demo: {
      caption: 'Una fila por técnica para contar y cruzar con la familia.',
      code: `t = challenge_df.assign(mitre=challenge_df['mitre'].str.split(',')).explode('mitre')
t['mitre'] = t['mitre'].str.strip()
pd.crosstab(t['family'], t['mitre'])`,
    },
    actions: [
      { task: 'Agrupar las muestras por familia de malware.', how: 'value_counts() y groupby("family").', crit: 'Agrupación correcta (20 %)' },
      { task: 'Extraer todas las IP de C2 y los dominios únicos.', how: 'dropna().unique() sobre c2_ip y c2_domain; anote qué familias los comparten.', crit: 'Extracción de IOCs (20 %)' },
      { task: 'Mapear las técnicas MITRE por familia.', how: 'split + explode de mitre y crosstab familia × técnica.', crit: 'Heatmap MITRE (25 %)' },
      { task: 'Crear el heatmap de capabilities vs. families (y familia × técnica MITRE).', how: 'explode de capability, crosstab y seaborn.heatmap con anotaciones.', crit: 'Heatmap MITRE (25 %)' },
      { task: 'Identificar patrones comunes de persistencia y evasión.', how: 'explode de persistence y evasion; conteo por familia.', crit: 'Insights de comportamiento (20 %)' },
      { task: 'Calcular el tamaño promedio por tipo de archivo.', how: 'groupby("type")["size_kb"].mean().', crit: 'Insights de comportamiento (20 %)' },
      { task: 'Dejar el análisis reproducible.', how: 'El cuaderno corre de arriba abajo sin errores sobre challenge_df.', crit: 'Código reproducible (15 %)' },
    ],
    deliverable: 'Perfil por familia + lista de C2 + heatmaps + conclusión sobre la capacidad que más amenaza a la unidad.',
  },

  6: {
    agenda: [
      { min: 5, step: 'Apertura: muestras nuevas sin etiquetar (PIR-3) y roles AD / CS / ML / CD.' },
      { min: 25, step: 'Conceptos: clasificar por comportamiento, codificación multivalor, fuga de información, validación con pocos datos y YARA.' },
      { min: 10, step: 'Metodologías: CRISP-DM, ATT&CK y ACH para la atribución técnica.' },
      { min: 10, step: 'Dossier del dataset y demostración: get_dummies sobre técnicas y capacidades.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones por rol.' },
    ],
    concepts: [
      { t: 'Clasificar por comportamiento', d: 'El hash cambia con cada variante; las TTP persisten. Subir en la Pirámide del Dolor hace al sensor más robusto.',
        ej: 'Features a partir de mitre, capability, persistence y evasion, no de md5/sha256.' },
      { t: 'Codificación multivalor', d: 'Cada técnica o capacidad se vuelve una columna 0/1 para que el modelo la use.',
        ej: 'df["mitre"].str.get_dummies(sep=",").' },
      { t: 'Fuga de información', d: 'Usar como feature algo que identifica la fila (hash, filename) da métricas perfectas y falsas.',
        ej: 'md5, sha256 y filename fuera del modelo.' },
      { t: 'Validación con pocos datos', d: '10 muestras y 5 familias: algunas clases tienen 1–2 ejemplos. Leave-one-out y honestidad sobre el límite.',
        ej: 'Un 100 % de accuracy aquí se reporta con la advertencia del tamaño de muestra.' },
      { t: 'YARA y ACH', d: 'YARA = strings + condition para el sensor de endpoints. ACH: buscar la evidencia que descarta las otras familias.',
        ej: 'Strings candidatos: dominios de C2 o la extensión del cifrado.' },
    ],
    demo: {
      caption: 'Matriz de features binarias sin columnas que filtren la respuesta.',
      code: `X = challenge_df['mitre'].str.get_dummies(sep=',')
X = X.join(challenge_df['capability'].str.get_dummies(sep=','), rsuffix='_cap')
X['size_kb'] = challenge_df['size_kb']
y = challenge_df['family']        # md5 / sha256 / filename fuera: fuga`,
    },
    actions: [
      { role: 'AD', task: 'Cargar, perfilar y limpiar el dataset de malware.', how: '¿Qué familia tiene más muestras válidas y qué campos tienen más nulos? ¿Qué columnas son obligatorias?', crit: 'Feature engineering de TTPs (25 %)' },
      { role: 'CS', task: 'Mapear técnicas ATT&CK y comportamientos por familia.', how: '¿Qué TTP diferencian AgentTesla, Emotet y Cobalt Strike? ¿Qué capacidad tiene mayor riesgo operativo?', crit: 'Feature engineering de TTPs (25 %)' },
      { role: 'ML', task: 'Entrenar y comparar un clasificador RandomForest / SVM.', how: '¿Qué features explican mejor la predicción? ¿Qué clase genera más falsos positivos o negativos?', crit: 'Clasificador funcional (30 %)' },
      { role: 'CD', task: 'Visualizar similitudes entre familias con clustering / PCA.', how: '¿Qué familias quedan más cercanas y por qué? ¿Qué variables explican los grupos?', crit: 'Visualizaciones (20 %)' },
      { task: 'Redactar reglas YARA conceptuales y el reporte técnico de 2–3 páginas.', how: 'Una regla por familia con strings justificados; adjunte el informe en PDF o DOCX.', crit: 'Reporte técnico 2–3 páginas (25 %)' },
    ],
    deliverable: 'Dataset limpio + mapa de TTP + modelo entrenado + reglas YARA conceptuales + reporte técnico (2–3 páginas).',
  },

  7: {
    agenda: [
      { min: 5, step: 'Apertura: tres fuentes que se superponen (PIR-1) y roles AD / CD / CS.' },
      { min: 25, step: 'Conceptos: fusión de fuentes, normalización y deduplicación, puntaje, grafo IOC ↔ actor y correlación ≠ atribución.' },
      { min: 10, step: 'Metodologías: ciclo de inteligencia, Admiralty, Diamante y priorización por riesgo.' },
      { min: 10, step: 'Pivotes cruzados entre retos (185.220.101.47, 91.108.4.11) y demostración de normalización.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones por rol.' },
    ],
    concepts: [
      { t: 'Fusión de fuentes', d: 'ThreatFox, FeodoTracker y URLhaus reportan con formatos y criterios distintos; la célula de fusión las unifica.',
        ej: 'Mismo esquema de columnas para todo el feed antes de puntuar.' },
      { t: 'Normalización y deduplicación', d: 'Un mismo IOC puede llegar con mayúsculas, espacios o esquema distinto y contar dos veces.',
        ej: 'str.strip().str.lower() y drop_duplicates sobre ioc.' },
      { t: 'Puntaje de riesgo', d: 'Severidad numérica × confianza, ajustada por fuente o antigüedad; la escala se documenta.',
        ej: 'Top 10 = los 10 mayores puntajes, con su explicación.' },
      { t: 'Grafo IOC ↔ actor', d: 'Red bipartita: nodos IOC y nodos actor; las aristas indican uso. El grado de un nodo mide su centralidad.',
        ej: 'Se enlaza también por técnica compartida (columna mitre) o cruzando con los retos 01 y 05.' },
      { t: 'Correlación ≠ atribución', d: 'Compartir infraestructura puede ser alquiler (bulletproof hosting, Tor), no cooperación entre actores.',
        ej: 'Una IP con dos actores exige más evidencia antes de concluir.' },
    ],
    demo: {
      caption: 'Normalizar, deduplicar y preparar las aristas del grafo.',
      code: `df = challenge_df.copy()
df['ioc'] = df['ioc'].str.strip().str.lower()
df = df.drop_duplicates('ioc')
aristas = df[['ioc', 'threat_actor']]
por_tecnica = df.groupby('mitre')['threat_actor'].unique()`,
    },
    actions: [
      { role: 'AD', task: 'Cargar, deduplicar y normalizar el feed IOC.', how: '¿Qué tipo de IOC domina? ¿Qué registros se descartan por calidad insuficiente o duplicidad?', crit: 'Pipeline normalización (20 %)' },
      { role: 'CD', task: 'Diseñar el score de riesgo y visualizar las correlaciones IOC ↔ actor.', how: '¿Qué distribución tiene el score final? ¿Qué actores aparecen más conectados en la red?', crit: 'Score riesgo (25 %) · Red de relaciones (20 %)' },
      { role: 'CS', task: 'Correlacionar IOC con threat actors y MITRE.', how: '¿Qué IOC o técnicas comparten varios actores? ¿Qué TTP justifican bloqueo inmediato?', crit: 'Correlación cruzada (20 %)' },
      { task: 'Entrega grupal: top 10 IOC críticos + red de correlación + explicación del score + reporte ejecutivo.', how: 'Red con leyenda (color por tipo de nodo) y reporte BLUF.', crit: 'Reporte (15 %)' },
    ],
    deliverable: 'Top 10 IOC críticos + red IOC ↔ actor con leyenda + explicación del puntaje + reporte ejecutivo.',
  },

  8: {
    agenda: [
      { min: 5, step: 'Apertura: anticipar la conducta del próximo ataque (PIR-3) y roles AD / CS / CD.' },
      { min: 25, step: 'Conceptos: TTP e IoA, táctica vs. técnica, solapamiento entre grupos, Sigma y D3FEND.' },
      { min: 10, step: 'Metodologías: ATT&CK, D3FEND, Pirámide del Dolor y ACH. Desarmar una regla Sigma real.' },
      { min: 10, step: 'Dossier del dataset y demostración: tabla pivote y sets de técnicas.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones por rol.' },
    ],
    concepts: [
      { t: 'TTP e IoA', d: 'Detectar la conducta (p. ej. volcado de LSASS) funciona aunque el adversario cambie toda su infraestructura.',
        ej: 'Cada fila del dataset es un grupo usando una técnica: material para detección de comportamiento.' },
      { t: 'Táctica vs. técnica', d: 'La táctica es el objetivo (Initial Access); la técnica es el cómo (T1566.001). La táctica con más técnicas indica dónde invertir en detección.',
        ej: 'Tabla pivote tactic × technique o tactic × group para el heatmap.' },
      { t: 'Solapamiento entre grupos', d: 'Intersección de sets de técnicas: técnicas compartidas elevan el riesgo de atribución errónea.',
        ej: 'Compare a nivel de subtécnica (T1566.001 ≠ T1566.002) y de técnica padre (T1566): el resultado cambia.' },
      { t: 'Reglas Sigma', d: 'Formato de detección independiente del SIEM: title, logsource, detection y condition. Se traduce a Splunk, Elastic o Sentinel.',
        ej: 'La columna detection y data_source orientan el logsource y la condición.' },
      { t: 'D3FEND y detectabilidad', d: 'Contramedida defensiva por técnica; la detectabilidad depende de tener la telemetría (data_source).',
        ej: 'La data_source más repetida es la telemetría que habilita más detecciones.' },
    ],
    demo: {
      caption: 'Matriz para el heatmap y técnicas por grupo para medir el solapamiento.',
      code: `pv = pd.crosstab(challenge_df['tactic'], challenge_df['group'])
sets = challenge_df.groupby('group')['technique_id'].apply(set)
padre = challenge_df['technique_id'].str.split('.').str[0]
sets_padre = padre.groupby(challenge_df['group']).apply(set)
sets_padre['APT28'] & sets_padre['FIN7']`,
    },
    actions: [
      { role: 'AD', task: 'Cargar ATT&CK, agrupar por táctica y técnica y calcular frecuencias.', how: '¿Qué táctica concentra más técnicas? ¿Qué APT tiene mayor diversidad de comportamiento?', crit: 'Agrupación y análisis (25 %)' },
      { role: 'CS', task: 'Analizar el solapamiento entre APT y proponer reglas Sigma y contramedidas D3FEND.', how: '¿Qué técnicas compartidas elevan el riesgo de confusión entre actores? ¿Qué regla Sigma detecta mejor una técnica prioritaria?', crit: 'Reglas Sigma (25 %)' },
      { role: 'CD', task: 'Construir el heatmap y las visualizaciones de TTP.', how: '¿Qué patrón visual separa mejor a los grupos? ¿Qué técnicas son outliers o muy repetidas?', crit: 'Heatmap TTPs (25 %)' },
      { task: 'Entrega grupal: heatmap + 3 reglas Sigma + mapeo defensivo + conclusión de detectabilidad.', how: 'Cada regla con title, logsource, detection y condition; indique la telemetría necesaria.', crit: 'Análisis detectabilidad (25 %)' },
    ],
    deliverable: 'Heatmap de TTP + 3 reglas Sigma + mapeo D3FEND + conclusión de detectabilidad.',
  },

  9: {
    agenda: [
      { min: 5, step: 'Apertura: equipos que "hablan" a intervalos regulares (PIR-2) y roles AD / CD / ML.' },
      { min: 25, step: 'Conceptos: botnet y C2, beaconing, features de flujo, desbalance de clases y comparación de modelos.' },
      { min: 10, step: 'Metodologías: CRISP-DM, fase C2 de la Kill Chain y ATT&CK. Origen y etiquetado de CTU-13.' },
      { min: 10, step: 'Dossier del dataset y demostración: rellenar familia y ratios seguros.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones por rol.' },
    ],
    concepts: [
      { t: 'Botnet y C2', d: 'Red de equipos infectados que reciben órdenes de un servidor; cada familia tiene su canal (IRC, HTTP, puertos propios).',
        ej: 'Neris, Rbot y Virut en CTU-13, con puertos como 6667, 4444 o 1032.' },
      { t: 'Beaconing', d: 'Conexiones cortas y regulares para pedir órdenes, seguidas a veces de una sesión larga de datos.',
        ej: 'Pares "flujo corto con pocos bytes → flujo largo con muchos bytes" al mismo destino.' },
      { t: 'Features de flujo', d: 'Proporciones como bytes/paquete o bytes/segundo generalizan mejor que una IP o un puerto concreto.',
        ej: 'Proteger la división cuando packets o duration son 0.' },
      { t: 'Desbalance de clases', d: 'Con 12 de 15 flujos botnet, decir siempre "Botnet" da 80 % de accuracy: F1 y la matriz de confusión dicen la verdad.',
        ej: 'Compare su modelo contra el clasificador trivial.' },
      { t: 'Comparación de modelos', d: 'Árbol de decisión (explicable) vs. Random Forest (más estable). Split estratificado para no perder clases pequeñas.',
        ej: 'F1 ≥ 0,80 es el umbral del reto; reporte ambos modelos.' },
    ],
    demo: {
      caption: 'Familia para flujos benignos y ratio sin divisiones por cero.',
      code: `df = challenge_df.copy()
df['botnet'] = df['botnet'].replace('', pd.NA).fillna('Benign')
df['bytes_pkt'] = df['bytes'] / df['packets'].replace(0, pd.NA)
df.groupby(['label', 'botnet']).size()`,
    },
    actions: [
      { role: 'AD', task: 'Explorar la distribución benigno vs. botnet y las familias CTU-13.', how: '¿Qué clase o familia está más representada? ¿Qué columnas muestran valores atípicos relevantes?', crit: 'Análisis por familia (25 %)' },
      { role: 'CD', task: 'Crear features de red y visualizar patrones.', how: '¿Qué puertos o protocolos separan mejor el tráfico botnet? ¿Qué ratio o duración difiere más entre clases?', crit: 'Feature engineering (25 %) · Visualizaciones (20 %)' },
      { role: 'ML', task: 'Entrenar Random Forest y Decision Tree con F1 ≥ 0,80.', how: '¿Qué modelo generaliza mejor y por qué? ¿Qué clase se confunde más en la matriz de confusión?', crit: 'Clasificador F1 ≥ 0.80 (30 %)' },
      { task: 'Entrega grupal: análisis exploratorio + features + comparación de modelos + visualizaciones por familia.', how: 'Tabla de métricas de ambos modelos frente al clasificador trivial.', crit: 'Análisis por familia (25 %)' },
    ],
    deliverable: 'EDA + features de red + comparación RF vs. árbol (F1 ≥ 0,80) + visualizaciones por familia.',
  },

  10: {
    agenda: [
      { min: 5, step: 'Apertura: la decisión de vigilancia del próximo trimestre (PIR-1) y roles AD / CS / CD.' },
      { min: 25, step: 'Conceptos: niveles de inteligencia, ecosistema de ransomware, victimología, tendencias con pocos datos y controles vinculados a TTP.' },
      { min: 10, step: 'Metodologías: ciclo de inteligencia, F3EAD (lo aprendido en el Reto 02) y D3FEND.' },
      { min: 10, step: 'Dossier del dataset y demostración: agregación por grupo y línea temporal.' },
      { min: 10, step: 'Discusión guiada y presentación de las acciones por rol.' },
    ],
    concepts: [
      { t: 'Niveles de inteligencia', d: 'Táctica (IOC), operacional (campaña) y estratégica (tendencias para decidir). Este reto es estratégico.',
        ej: 'El producto es una recomendación al mando, no una lista de IOC.' },
      { t: 'Sitios de filtración', d: 'Los grupos publican a sus víctimas para presionar el pago (doble extorsión). Son fuente de victimología.',
        ej: 'url_leak es contexto: nunca se navega desde la red institucional.' },
      { t: 'Victimología', d: 'Sector, país y tamaño de las víctimas revelan cómo elige sus blancos cada grupo.',
        ej: 'Cruce de group con sector, country y ransom_usd.' },
      { t: 'Tendencias con pocos datos', d: 'Con 12 víctimas y un sector por fila no hay tendencia sectorial: se analiza por grupo, monto y ritmo de publicación.',
        ej: 'Intervalo entre fechas de published para medir el ritmo.' },
      { t: 'Controles vinculados a TTP', d: 'Una recomendación vale si corta una técnica concreta del grupo prioritario.',
        ej: 'TTP de LockBit del Reto 02 e IOC del feed (ioc_df) → controles D3FEND.' },
    ],
    demo: {
      caption: 'Víctimas y rescate por grupo, y fechas reales para la línea temporal.',
      code: `df = challenge_df.copy()
df['published'] = pd.to_datetime(df['published'])
df.groupby('group').agg(victimas=('victim', 'count'), rescate=('ransom_usd', 'sum'))
lockbit_iocs = ioc_df[ioc_df['threat_actor'].str.contains('LockBit', na=False)]`,
    },
    actions: [
      { role: 'AD', task: 'Analizar las víctimas por grupo, sector y país.', how: '¿Qué sector aparece más afectado? ¿Qué país concentra más víctimas? Advierta el límite de una víctima por sector.', crit: 'Análisis estadístico (25 %)' },
      { role: 'CS', task: 'Correlacionar el ransomware con TTP e IOC de LockBit.', how: '¿Qué TTP explican mayor impacto? ¿Qué controles reducen mejor el riesgo? Use ioc_df y la campaña del Reto 02.', crit: 'Correlación con TTPs (25 %)' },
      { role: 'CD', task: 'Construir la línea temporal y las visualizaciones de tendencia.', how: '¿Hay picos de actividad por fecha o grupo? ¿Qué visualización comunica mejor la evolución?', crit: 'Visualizaciones (25 %)' },
      { task: 'Entrega grupal: tendencias + actor prioritario + TTP + recomendaciones defensivas.', how: 'Briefing al mando con una recomendación única y controles vinculados a técnicas.', crit: 'Recomendaciones de mitigación (25 %)' },
    ],
    deliverable: 'Tendencias + actor prioritario + TTP + recomendaciones defensivas (briefing estratégico al mando).',
  },
}
