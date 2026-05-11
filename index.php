<?php
session_start();
require_once 'functions.php';

// ================= ЗАЩИТА ОТ INFORMATION DISCLOSURE =================
// Вывод ошибок на экран уже запрещён настройкой в functions.php.
// Дополнительная страховка: все исключения обрабатываются с логированием.

$pdo = getPDO();

$errors = [];
$values = [];
$success = false;
$message = '';
$authError = '';

$currentAppId = $_SESSION['app_id'] ?? null;
$isAuthenticated = $currentAppId && loadApplication($pdo, $currentAppId);

if (isset($_GET['logout'])) {
    unset($_SESSION['app_id']);
    session_destroy();
    header('Location: index.php');
    exit;
}

// Обработка входа
if ($_SERVER['REQUEST_METHOD'] === 'POST' && isset($_POST['action']) && $_POST['action'] === 'login') {
    // ================= ПРОВЕРКА CSRF =================
    if (!checkCsrfToken($_POST['csrf_token'] ?? '')) {
        die('Неверный CSRF-токен. Обновите страницу и попробуйте снова.');
    }
    $login = trim($_POST['login'] ?? '');
    $password = $_POST['password'] ?? '';
    $appId = authenticateApplication($pdo, $login, $password);
    if ($appId) {
        $_SESSION['app_id'] = $appId;
        header('Location: index.php');
        exit;
    } else {
        $authError = 'Неверный логин или пароль.';
    }
}

// Обработка отправки / изменения формы
if ($_SERVER['REQUEST_METHOD'] === 'POST' && !isset($_POST['action'])) {
    // ================= ПРОВЕРКА CSRF =================
    if (!checkCsrfToken($_POST['csrf_token'] ?? '')) {
        die('Неверный CSRF-токен. Обновите страницу и попробуйте снова.');
    }

    $form = [
        'full_name'       => trim($_POST['full_name'] ?? ''),
        'phone'           => trim($_POST['phone'] ?? ''),
        'email'           => trim($_POST['email'] ?? ''),
        'birth_date'      => trim($_POST['birth_date'] ?? ''),
        'gender'          => $_POST['gender'] ?? '',
        'languages'       => $_POST['languages'] ?? [],
        'biography'       => trim($_POST['biography'] ?? ''),
        'contract_agreed' => $_POST['contract_agreed'] ?? ''
    ];

    $validationErrors = validate($form);

    if (!empty($validationErrors)) {
        setcookie('form_errors', json_encode($validationErrors), 0, '/');
        setcookie('form_values', json_encode($form), 0, '/');
        $errors = $validationErrors;
        $values = $form;
    } else {
        try {
            if ($isAuthenticated) {
                saveApplication($pdo, $form, $currentAppId);
                $success = true;
            } else {
                $appId = saveApplication($pdo, $form, null);
                $credentials = generateCredentials($pdo, $appId);
                $success = true;
                $message = "Ваши данные для входа: Логин: <b>{$credentials['login']}</b>, Пароль: <b>{$credentials['password']}</b> (сохраните, он не будет показан снова)";
                setcookie('saved_data', json_encode($form), time() + 31536000, '/');
            }
            setcookie('form_errors', '', time() - 3600, '/');
            setcookie('form_values', '', time() - 3600, '/');
            $values = $form;
        } catch (Exception $e) {
            // Ошибка уже логирована в saveApplication, пользователь видит общее сообщение
            $errors['_db'] = 'Ошибка сохранения данных. Попробуйте позже.';
            setcookie('form_errors', json_encode($errors), 0, '/');
            setcookie('form_values', json_encode($form), 0, '/');
            $values = $form;
        }
    }
}

if (!$isAuthenticated) {
    if (isset($_COOKIE['form_errors'])) {
        $errors = json_decode($_COOKIE['form_errors'], true) ?: [];
        setcookie('form_errors', '', time() - 3600, '/');
    }
    if (isset($_COOKIE['form_values'])) {
        $values = json_decode($_COOKIE['form_values'], true) ?: [];
        setcookie('form_values', '', time() - 3600, '/');
    }
    if (empty($values) && isset($_COOKIE['saved_data'])) {
        $decoded = json_decode($_COOKIE['saved_data'], true);
        if (is_array($decoded)) {
            $values = $decoded;
        } else {
            setcookie('saved_data', '', time() - 3600, '/');
        }
    }
} else {
    $app = loadApplication($pdo, $currentAppId);
    if ($app) {
        $values = [
            'full_name'       => $app['full_name'],
            'phone'           => $app['phone'],
            'email'           => $app['email'],
            'birth_date'      => $app['birth_date'],
            'gender'          => $app['gender'],
            'biography'       => $app['biography'] ?? '',
            'contract_agreed' => $app['contract_agreed'] ? '1' : '0',
            'languages'       => $app['languages'] ?? []
        ];
    }
}
?>
<!DOCTYPE html>
<html lang="ru">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Анкета – u82674</title>
    <link rel="stylesheet" href="styles.css">
</head>
<body>
    <div class="container">
        <h1>Анкета студента</h1>

        <?php if ($isAuthenticated): ?>
            <p>Вы вошли как <strong><?= h($values['full_name'] ?? '') ?></strong>. <a href="?logout">Выйти</a></p>
        <?php else: ?>
            <div class="login-form">
                <h3>Вход для редактирования</h3>
                <?php if ($authError): ?>
                    <div class="error-block"><?= h($authError) ?></div>
                <?php endif; ?>
                <form method="post">
                    <!-- CSRF-токен -->
                    <input type="hidden" name="csrf_token" value="<?= generateCsrfToken() ?>">
                    <input type="hidden" name="action" value="login">
                    <div class="form-group">
                        <label>Логин:</label>
                        <input type="text" name="login" required>
                    </div>
                    <div class="form-group">
                        <label>Пароль:</label>
                        <input type="password" name="password" required>
                    </div>
                    <button type="submit">Войти</button>
                </form>
            </div>
            <hr>
        <?php endif; ?>

        <?php if ($success): ?>
            <div class="success-block">Данные успешно сохранены!</div>
            <?php if ($message): ?>
                <div class="message"><?= $message /* здесь уже экранировано при генерации */ ?></div>
            <?php endif; ?>
        <?php endif; ?>

        <?php if (!empty($errors)): ?>
            <div class="error-block">
                <ul>
                    <?php foreach ($errors as $field => $msg): ?>
                        <li><strong><?= h($field) ?>:</strong> <?= h($msg) ?></li>
                    <?php endforeach; ?>
                </ul>
            </div>
        <?php endif; ?>

        <form method="post">
            <!-- CSRF-токен -->
            <input type="hidden" name="csrf_token" value="<?= generateCsrfToken() ?>">

            <div class="form-group <?= isset($errors['full_name']) ? 'error' : '' ?>">
                <label for="full_name">ФИО</label>
                <input type="text" id="full_name" name="full_name" 
                       value="<?= h($values['full_name'] ?? '') ?>" required>
                <?php if (isset($errors['full_name'])): ?>
                    <span class="error-hint"><?= h($errors['full_name']) ?></span>
                <?php endif; ?>
            </div>

            <div class="form-group <?= isset($errors['phone']) ? 'error' : '' ?>">
                <label for="phone">Телефон</label>
                <input type="tel" id="phone" name="phone" 
                       value="<?= h($values['phone'] ?? '') ?>" required>
                <?php if (isset($errors['phone'])): ?>
                    <span class="error-hint"><?= h($errors['phone']) ?></span>
                <?php endif; ?>
            </div>

            <div class="form-group <?= isset($errors['email']) ? 'error' : '' ?>">
                <label for="email">E-mail</label>
                <input type="email" id="email" name="email" 
                       value="<?= h($values['email'] ?? '') ?>" required>
                <?php if (isset($errors['email'])): ?>
                    <span class="error-hint"><?= h($errors['email']) ?></span>
                <?php endif; ?>
            </div>

            <div class="form-group <?= isset($errors['birth_date']) ? 'error' : '' ?>">
                <label for="birth_date">Дата рождения</label>
                <input type="date" id="birth_date" name="birth_date" 
                       value="<?= h($values['birth_date'] ?? '') ?>" required>
                <?php if (isset($errors['birth_date'])): ?>
                    <span class="error-hint"><?= h($errors['birth_date']) ?></span>
                <?php endif; ?>
            </div>

            <div class="form-group <?= isset($errors['gender']) ? 'error' : '' ?>">
                <label>Пол</label>
                <div class="radio-group">
                    <label>
                        <input type="radio" name="gender" value="male" 
                               <?= ($values['gender'] ?? '') === 'male' ? 'checked' : '' ?>>
                        Мужской
                    </label>
                    <label>
                        <input type="radio" name="gender" value="female" 
                               <?= ($values['gender'] ?? '') === 'female' ? 'checked' : '' ?>>
                        Женский
                    </label>
                </div>
                <?php if (isset($errors['gender'])): ?>
                    <span class="error-hint"><?= h($errors['gender']) ?></span>
                <?php endif; ?>
            </div>

            <div class="form-group <?= isset($errors['languages']) ? 'error' : '' ?>">
                <label for="languages">Любимый язык программирования</label>
                <select name="languages[]" id="languages" multiple required>
                    <?php
                    $langs = [
                        1 => 'Pascal', 2 => 'C', 3 => 'C++', 4 => 'JavaScript',
                        5 => 'PHP', 6 => 'Python', 7 => 'Java', 8 => 'Haskell',
                        9 => 'Clojure', 10 => 'Prolog', 11 => 'Scala', 12 => 'Go'
                    ];
                    $selected = $values['languages'] ?? [];
                    foreach ($langs as $id => $name):
                        $sel = in_array((string)$id, array_map('strval', $selected)) ? 'selected' : '';
                    ?>
                        <option value="<?= $id ?>" <?= $sel ?>><?= $name ?></option>
                    <?php endforeach; ?>
                </select>
                <?php if (isset($errors['languages'])): ?>
                    <span class="error-hint"><?= h($errors['languages']) ?></span>
                <?php endif; ?>
            </div>

            <div class="form-group">
                <label for="biography">Биография</label>
                <textarea id="biography" name="biography" rows="5"><?= h($values['biography'] ?? '') ?></textarea>
            </div>

            <div class="form-group checkbox-group <?= isset($errors['contract']) ? 'error' : '' ?>">
                <input type="checkbox" id="contract" name="contract_agreed" value="1"
                       <?= ($values['contract_agreed'] ?? '') === '1' ? 'checked' : '' ?> required>
                <label for="contract">С контрактом ознакомлен(а)</label>
                <?php if (isset($errors['contract'])): ?>
                    <span class="error-hint"><?= h($errors['contract']) ?></span>
                <?php endif; ?>
            </div>

            <button type="submit">Сохранить</button>
        </form>
    </div>
</body>
</html>